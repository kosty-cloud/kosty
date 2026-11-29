"""Configuration management for Kosty.

Loads kosty.yaml from the current directory or ~/.kosty/config.yaml,
merges profile-specific overrides on top of the defaults, and validates
everything before the scan starts. Failing fast on a bad config is much
better than discovering a typo mid-scan.

Profile resolution order (highest priority first):
  1. CLI flags (--region, --max-workers, etc.)
  2. Named profile block in kosty.yaml
  3. 'default' block in kosty.yaml
  4. Hardcoded defaults in DEFAULT_CONFIG

AWS session creation lives here too (get_aws_session) because the session
configuration — role ARN, MFA serial, profile name — is part of the config.
"""

import os
import re
import sys
import threading
import yaml
import boto3
import fnmatch
from pathlib import Path
from typing import Dict, Any, Optional, List
from .exceptions import ConfigValidationError, ConfigNotFoundError, AuthenticationError


def _summarize_auth_error(exc: Exception) -> str:
    """Return a short, filtered description of an auth exception.

    Reports the exception class name and the first line of its message,
    truncated, so a verbose boto3/botocore stack string (which can echo
    request parameters) is not dumped wholesale into the output.
    """
    first_line = str(exc).strip().splitlines()[0] if str(exc).strip() else ''
    if len(first_line) > 200:
        first_line = first_line[:200] + '…'
    name = type(exc).__name__
    return f"{name}: {first_line}" if first_line else name


# AWS region names follow <area>-[<qualifier>-]<direction>-<n> (us-east-1,
# us-gov-west-1, cn-north-1, eu-isoe-west-1, ap-southeast-5). AWS adds regions
# regularly, so validate the format instead of a hard-coded list that goes stale
# (the old list rejected eu-south-1, il-central-1, ap-southeast-5, ...).
REGION_PATTERN = re.compile(r'^[a-z]{2}(-[a-z]+)+-\d{1,2}$')


def is_valid_region_name(region: Any) -> bool:
    """Return True when *region* is a well-formed AWS region name."""
    return isinstance(region, str) and bool(REGION_PATTERN.match(region))


def normalize_service_name(name: Any) -> str:
    """Canonical form used to compare service names from config and registry.

    kosty.yaml accepts 'public_exposure', 'publicexposure' or 'PublicExposure'
    while the registry calls the service 'PublicExposure'; comparing the
    lower-cased name without separators makes every spelling match.
    """
    return re.sub(r'[\s_-]', '', str(name)).lower()

# Valid Kosty services
VALID_SERVICES = [
    'ec2', 's3', 'rds', 'lambda', 'ebs', 'iam', 'eip',
    'lb', 'nat', 'sg', 'cloudwatch', 'dynamodb',
    'route53', 'apigateway', 'backup', 'snapshots',
    'bedrock', 'sagemaker', 'waf', 'ecs', 'sns', 'sqs',
    'kms', 'acm', 'elasticache', 'cloudtrail', 'vpc',
    'guardduty', 'config', 'secretsmanager', 'ssm',
    'publicexposure', 'public_exposure',
]
_VALID_SERVICES_NORMALIZED = {normalize_service_name(s) for s in VALID_SERVICES}

# Canonical default worker count for the scan thread pools. Referenced by the
# CLI group, common_options, ScanEngine, and DEFAULT_CONFIG so there is a single
# source of truth instead of scattered literals.
DEFAULT_MAX_WORKERS = 5

# Opt-in fail-closed plugin loading. When True, a plugin file present on disk
# but absent from plugins.sha256 is refused instead of warned-and-allowed.
DEFAULT_STRICT_PLUGINS = False

# boto3 client socket timeouts (seconds) and retries. 60s connect and 60s read
# are boto3's own defaults; DEFAULT_MAX_RETRIES counts the retries after the
# first attempt (4 attempts in all), in botocore's 'standard' retry mode unless
# AWS_RETRY_MODE or the AWS profile's retry_mode says otherwise. kosty.yaml
# tunes them for slow or degraded accounts; build_boto_config() turns them into
# the botocore Config used at client-construction time.
DEFAULT_CONNECT_TIMEOUT = 60
DEFAULT_READ_TIMEOUT = 60
DEFAULT_MAX_RETRIES = 3
# Accounts scanned at the same time in an organization scan (each one runs
# max_workers threads): a conservative default against API throttling.
DEFAULT_MAX_ACCOUNTS = 4
MAX_ACCOUNTS_LIMIT = 50

# Hardcoded defaults
DEFAULT_CONFIG = {
    'organization': False,
    'regions': ['us-east-1'],
    'max_workers': DEFAULT_MAX_WORKERS,
    'output': 'console',
    'cross_account_role': 'OrganizationAccountAccessRole',
    'org_admin_account_id': None,
    'save_to': None,
    'role_arn': None,
    'aws_profile': None,
    'mfa_serial': None,
    'duration_seconds': 3600,
    'strict_plugins': DEFAULT_STRICT_PLUGINS,
    'save_to_allow_outside': False,
    'connect_timeout': DEFAULT_CONNECT_TIMEOUT,
    'read_timeout': DEFAULT_READ_TIMEOUT,
    'max_retries': DEFAULT_MAX_RETRIES,
    'max_accounts': None,  # None: min(max_workers, DEFAULT_MAX_ACCOUNTS)
}

DEFAULT_THRESHOLDS = {
    'ec2_cpu': 20,
    'rds_cpu': 20,
    'lambda_memory': 512,
    'stopped_days': 7,
    'idle_days': 7,
    'old_snapshot_days': 30,
    'ami_days': 180,
    'ebs_iops': 1,
    'max_metrics': 50,
}

# Older kosty.yaml files used different names for two thresholds. Read the old
# name as a fallback so existing configs keep working after the rename.
THRESHOLD_ALIASES = {
    'old_snapshot_days': 'snapshot_days',
}


def resolve_threshold(kwargs: Dict[str, Any], kwarg_name: str, canonical_key: str, default: Any) -> Any:
    """Resolve a check cutoff with precedence: CLI kwarg > kosty.yaml > default.

    An explicitly forwarded CLI flag (present in kwargs) always wins. Otherwise
    the value comes from the config_manager threshold if one is set, else the
    hardcoded default.
    """
    if kwarg_name in kwargs and kwargs[kwarg_name] is not None:
        return kwargs[kwarg_name]
    config_manager = kwargs.get('config_manager')
    if config_manager is not None:
        return config_manager.get_threshold(canonical_key, default)
    return default


_RETRY_MODES = ('legacy', 'standard', 'adaptive')


def build_boto_config(config_manager: Optional["ConfigManager"] = None,
                      retry_mode: Optional[str] = None) -> "Config":
    """Build a botocore Config with the configured socket timeouts and retries.

    Reads connect_timeout, read_timeout, and max_retries from the given
    ConfigManager (falling back to the module defaults when no manager is
    supplied or a key is unset). The result is passed as `config=` when a
    service client is constructed so slow or degraded accounts can be tuned
    through kosty.yaml instead of only the AWS_DEFAULT_SOCKET_TIMEOUT env var.

    retry_mode is the ``retry_mode`` of the AWS profile in use, if any.
    """
    from botocore.config import Config

    if config_manager is not None:
        connect_timeout = config_manager.get('connect_timeout', DEFAULT_CONNECT_TIMEOUT)
        read_timeout = config_manager.get('read_timeout', DEFAULT_READ_TIMEOUT)
        max_retries = config_manager.get('max_retries', DEFAULT_MAX_RETRIES)
    else:
        connect_timeout = DEFAULT_CONNECT_TIMEOUT
        read_timeout = DEFAULT_READ_TIMEOUT
        max_retries = DEFAULT_MAX_RETRIES

    # max_retries counts the retries after the first attempt, hence +1.
    # Mode, as botocore resolves it: AWS_RETRY_MODE, then the profile's
    # retry_mode; when neither is set, 'standard' (retries every throttling /
    # transient error code with backoff and a retry quota) instead of
    # botocore's own older 'legacy' default.
    mode = os.environ.get('AWS_RETRY_MODE') or (retry_mode if retry_mode in _RETRY_MODES else None) or 'standard'
    return Config(
        connect_timeout=connect_timeout,
        read_timeout=read_timeout,
        retries={'total_max_attempts': max_retries + 1, 'mode': mode},
    )


def role_session_name(suffix: str) -> str:
    """A valid STS RoleSessionName: ASCII [\\w+=,.@-], at most 64 characters.

    Python's \\w is Unicode by default, so an accented profile name passed the
    old filter and AssumeRole rejected it; long names exceeded 64 characters.
    """
    safe = re.sub(r'[^\w+=,.@-]', '-', str(suffix), flags=re.ASCII)
    return f'kosty-{safe}'[:64]


def _split_regions(value: Any) -> List[str]:
    """Turn 'a, b' or ['a', 'b'] into a clean list of region names."""
    if value is None:
        return []
    if isinstance(value, str):
        items = value.split(',')
    else:
        items = list(value)
    return [str(r).strip() for r in items if str(r).strip()]


def resolve_run_settings(config_manager: Optional["ConfigManager"],
                         cli_args: Optional[Dict[str, Any]] = None,
                         group_args: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Resolve the scan settings with one precedence rule for every command.

    Precedence, highest first:
      1. an option given on the command itself (``cli_args``)
      2. an option given on the ``kosty`` group (``group_args``)
      3. the selected profile block of kosty.yaml
      4. the ``default`` block of kosty.yaml
      5. DEFAULT_CONFIG

    A ``None`` value in ``cli_args``/``group_args`` means "not given" and never
    overrides a lower layer. This is what keeps an unset ``--organization`` or
    ``--max-workers`` from overwriting the value in kosty.yaml.

    Regions: an explicit ``--regions`` or ``--region`` (command, then group)
    beats the config; otherwise kosty.yaml ``regions:`` (or ``region:``); otherwise
    ``['us-east-1']``.

    Returns a dict with: regions, max_workers, organization, cross_account_role,
    org_admin_account_id, save_to, max_accounts (None when unset: EngineScanner
    then uses min(max_workers, DEFAULT_MAX_ACCOUNTS)).
    """
    cli_args = cli_args or {}
    group_args = group_args or {}
    file_config = getattr(config_manager, 'file_config', {}) if config_manager else {}
    config = config_manager.config if config_manager else DEFAULT_CONFIG

    regions: List[str] = []
    for layer in (cli_args, group_args):
        if layer.get('regions'):
            regions = _split_regions(layer['regions'])
        elif layer.get('region'):
            regions = _split_regions(layer['region'])
        if regions:
            bad = [r for r in regions if not is_valid_region_name(r)]
            if bad:
                raise ConfigValidationError(f"Invalid region: {', '.join(bad)}")
            break
    if not regions and config_manager is not None:
        # The selected profile wins over the default block, `region:` or `regions:`.
        for block in (getattr(config_manager, 'profile_block', {}), getattr(config_manager, 'default_block', {})):
            if block.get('regions'):
                regions = _split_regions(block['regions'])
            elif block.get('region'):
                regions = _split_regions(block['region'])
            if regions:
                break
    if not regions and file_config.get('regions'):
        regions = _split_regions(file_config['regions'])
    if not regions:
        regions = list(DEFAULT_CONFIG['regions'])
    regions = list(dict.fromkeys(regions))  # `--regions a,a` must not scan twice

    def pick(key: str) -> Any:
        for layer in (cli_args, group_args):
            if layer.get(key) is not None:
                return layer[key]
        value = config.get(key)
        return DEFAULT_CONFIG.get(key) if value is None else value

    return {
        'regions': regions,
        'max_workers': pick('max_workers') or DEFAULT_MAX_WORKERS,
        'organization': bool(pick('organization')),
        'cross_account_role': pick('cross_account_role') or DEFAULT_CONFIG['cross_account_role'],
        'org_admin_account_id': pick('org_admin_account_id'),
        'save_to': pick('save_to'),
        'max_accounts': pick('max_accounts'),
    }


_MFA_PROMPT_LOCK = threading.Lock()


class ConfigManager:
    """Loads, merges, and validates Kosty configuration.

    Instantiate once per command invocation. The constructor loads the
    config file, applies the requested profile on top of the defaults,
    and raises ConfigValidationError immediately if anything looks wrong.
    Failing here is intentional — better than a cryptic boto3 error
    halfway through a 20-region org scan.
    """
    
    def __init__(self, config_file: Optional[str] = None, profile: str = "default"):
        self.config_file = config_file
        self.profile = profile
        self.config = {}
        self.raw_config = {}
        # Keys actually set in kosty.yaml (default block + selected profile),
        # without DEFAULT_CONFIG. Lets callers tell "the user chose regions"
        # apart from "regions is the built-in default".
        self.file_config: Dict[str, Any] = {}

        self._load_config()
        self._validate_config()
    
    def _find_config_file(self) -> Optional[str]:
        """Walk the standard config search path and return the first match.

        Explicit --config-file always wins. Otherwise we check the working
        directory first (useful for per-project configs), then the home
        directory (useful for a global personal config).
        """
        if self.config_file:
            if os.path.exists(self.config_file):
                return self.config_file
            raise ConfigNotFoundError(f"Config file not found: {self.config_file}")
        
        for filename in ['kosty.yaml', 'kosty.yml', '.kosty.yaml', '.kosty.yml']:
            if os.path.exists(filename):
                return filename

        home_config = Path.home() / '.kosty' / 'config.yaml'
        if home_config.exists():
            return str(home_config)
        
        return None
    
    def _load_config(self) -> None:
        """Load and merge config layers: defaults → global → profile."""
        config_path = self._find_config_file()
        
        if not config_path:
            self.raw_config = {'default': {}}
            self.config = DEFAULT_CONFIG.copy()
            if self.profile != 'default':
                self._raise_unknown_profile(None)
            return
        
        try:
            with open(config_path, 'r') as f:
                self.raw_config = yaml.safe_load(f) or {}
        except yaml.YAMLError as e:
            raise ConfigValidationError(f"Invalid YAML syntax in {config_path}: {e}")
        except Exception as e:
            raise ConfigValidationError(f"Failed to load config file {config_path}: {e}")

        if not isinstance(self.raw_config, dict):
            raise ConfigValidationError(f"{config_path}: top level must be a mapping")
        # An empty block (`default:` / `exclude:` / a profile with no body) is
        # YAML null; treat it as an empty mapping instead of crashing later.
        for key in ('default', 'profiles', 'exclude', 'thresholds'):
            if key in self.raw_config and self.raw_config[key] is None:
                self.raw_config[key] = {}
            if key in self.raw_config and not isinstance(self.raw_config[key], dict):
                raise ConfigValidationError(f"{config_path}: '{key}' must be a mapping")
        for name, body in list(self.raw_config.get('profiles', {}).items()):
            if body is None:
                self.raw_config['profiles'][name] = {}
            elif not isinstance(body, dict):
                raise ConfigValidationError(f"{config_path}: profile '{name}' must be a mapping")
            else:
                for key in ('exclude', 'thresholds'):
                    if key in body and body[key] is None:
                        body[key] = {}
                    if key in body and not isinstance(body[key], dict):
                        raise ConfigValidationError(
                            f"{config_path}: '{key}' of profile '{name}' must be a mapping")
                if 'exclude' in body:
                    body['exclude'] = self._normalize_exclusions(body['exclude'])
        if 'exclude' in self.raw_config:
            self.raw_config['exclude'] = self._normalize_exclusions(self.raw_config['exclude'])
        # Kept apart so a profile's `region:` can win over the default block's
        # `regions:` (merging both into one dict lost that distinction).
        self.default_block = dict(self.raw_config.get('default') or {})
        self.profile_block = dict((self.raw_config.get('profiles') or {}).get(self.profile) or {}) \
            if self.profile != 'default' else {}

        self.config = DEFAULT_CONFIG.copy()

        if 'default' in self.raw_config:
            self.config.update(self.raw_config['default'])
            self.file_config.update(self.raw_config['default'])

        if self.profile != 'default':
            profiles = self.raw_config.get('profiles', {})
            if self.profile in profiles:
                self.config.update(profiles[self.profile])
                self.file_config.update(profiles[self.profile])
            else:
                self._raise_unknown_profile(config_path)
    
    @staticmethod
    def _normalize_exclusions(block: Dict[str, Any]) -> Dict[str, Any]:
        """Accept a single value where a list is expected; account ids as strings.

        `services: ec2` used to be iterated letter by letter ("Unknown service:
        e"), `accounts: 123456789012` crashed (int is not iterable), and an
        unquoted account id loaded as int never matched an account.
        """
        normalized = {}
        for key, value in (block or {}).items():
            if value is None:
                value = []
            elif not isinstance(value, list):
                value = [value]
            if key == 'accounts':
                value = [str(v) for v in value]
            normalized[key] = value
        return normalized

    def _raise_unknown_profile(self, config_path: Optional[str]) -> None:
        """Fail on a --profile that the config does not define.

        Silently falling back to 'default' scanned the wrong account/regions
        when the profile name had a typo.
        """
        known = ', '.join(self.get_all_profiles())
        where = config_path or 'no config file found'
        raise ConfigValidationError(
            f"Profile '{self.profile}' not found ({where}). Known profiles: {known}")

    def _validate_config(self) -> None:
        """Validate all config values and collect errors before raising.

        Collects every problem rather than stopping at the first one,
        so users can fix everything in one pass instead of playing
        whack-a-mole with validation errors.
        """
        errors = []
        
        regions = self.config.get('regions', [])
        if isinstance(regions, str):
            regions = [regions]
        
        if not isinstance(regions, list):
            errors.append("'regions' must be a list of region names")
            regions = []
        for region in regions:
            if not is_valid_region_name(region):
                errors.append(f"Invalid region: {region}")
        if 'region' in self.config and not is_valid_region_name(self.config['region']):
            errors.append(f"Invalid region: {self.config['region']}")

        excluded_services = self.get_exclusions().get('services', [])
        for service in excluded_services:
            if normalize_service_name(service) not in _VALID_SERVICES_NORMALIZED:
                errors.append(f"Unknown service: {service}")
        
        excluded_arns = self.get_exclusions().get('arns', [])
        for arn in excluded_arns:
            # Any partition: arn:aws:, arn:aws-us-gov:, arn:aws-cn:, arn:aws-iso-b: ...
            if not isinstance(arn, str) or not re.match(r'^arn:aws(-[a-z]+)*:', arn):
                errors.append(f"Invalid ARN: {arn}")
        
        excluded_tags = self.get_exclusions().get('tags', [])
        for tag in excluded_tags:
            if not isinstance(tag, dict):
                errors.append("Tag exclusion must be a dict with 'key' field")
            elif 'key' not in tag:
                errors.append("Tag exclusion must have 'key' field")
        
        if 'organization' in self.config and not isinstance(self.config['organization'], bool):
            errors.append("'organization' must be boolean")

        if 'strict_plugins' in self.config and not isinstance(self.config['strict_plugins'], bool):
            errors.append("'strict_plugins' must be boolean")

        if 'save_to_allow_outside' in self.config and not isinstance(self.config['save_to_allow_outside'], bool):
            errors.append("'save_to_allow_outside' must be boolean")
        
        if 'max_workers' in self.config:
            if (not isinstance(self.config['max_workers'], int) or isinstance(self.config['max_workers'], bool)
                    or self.config['max_workers'] <= 0):
                errors.append("'max_workers' must be positive integer")
            elif self.config['max_workers'] > 200:
                errors.append("'max_workers' must be <= 200 (AWS API rate limits)")
        
        if 'duration_seconds' in self.config:
            if not isinstance(self.config['duration_seconds'], int) or self.config['duration_seconds'] <= 0:
                errors.append("'duration_seconds' must be positive integer")
            elif self.config['duration_seconds'] > 43200:
                errors.append("'duration_seconds' must be <= 43200 (12h AWS maximum)")

        for timeout_key in ('connect_timeout', 'read_timeout'):
            if timeout_key in self.config:
                value = self.config[timeout_key]
                if not isinstance(value, (int, float)) or isinstance(value, bool) or value <= 0:
                    errors.append(f"'{timeout_key}' must be a positive number (seconds)")

        if 'max_retries' in self.config:
            value = self.config['max_retries']
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                errors.append("'max_retries' must be a non-negative integer")

        if self.config.get('max_accounts') is not None:
            value = self.config['max_accounts']
            if (not isinstance(value, int) or isinstance(value, bool)
                    or not 1 <= value <= MAX_ACCOUNTS_LIMIT):
                errors.append(f"'max_accounts' must be an integer between 1 and {MAX_ACCOUNTS_LIMIT}")
        
        thresholds = self.get_thresholds()
        for key, value in thresholds.items():
            if not isinstance(value, (int, float)) or value <= 0:
                errors.append(f"Invalid threshold '{key}': {value}")
        
        if errors:
            # Printed once, by the CLI (load_config_or_exit), not here as well.
            raise ConfigValidationError('\n'.join(errors))
    
    def get(self, key: str, default: Any = None) -> Any:
        """Return a config value by key, with an optional default."""
        return self.config.get(key, default)
    
    def get_thresholds(self) -> Dict[str, Any]:
        """Return thresholds with profile overrides applied on top of globals."""
        thresholds = DEFAULT_THRESHOLDS.copy()
        
        if 'thresholds' in self.raw_config:
            thresholds.update(self._canonicalize_thresholds(self.raw_config['thresholds']))
        
        if self.profile != 'default':
            profiles = self.raw_config.get('profiles', {})
            if self.profile in profiles:
                profile_thresholds = profiles[self.profile].get('thresholds') or {}
                thresholds.update(self._canonicalize_thresholds(profile_thresholds))
        
        return thresholds

    @staticmethod
    def _canonicalize_thresholds(raw: Dict[str, Any]) -> Dict[str, Any]:
        """Map any legacy threshold key names onto their canonical names."""
        result = dict(raw or {})
        for canonical, legacy in THRESHOLD_ALIASES.items():
            if canonical not in result and legacy in result:
                result[canonical] = result[legacy]
        return result
    
    def get_threshold(self, key: str, default: Any = None) -> Any:
        """Return a single threshold value by key."""
        return self.get_thresholds().get(key, default)
    
    def get_exclusions(self) -> Dict[str, List]:
        """Return exclusions with profile additions merged in."""
        exclusions = {
            'accounts': [],
            'regions': [],
            'services': [],
            'arns': [],
            'tags': []
        }
        
        if 'exclude' in self.raw_config:
            for key in exclusions.keys():
                exclusions[key].extend(self.raw_config['exclude'].get(key) or [])

        if self.profile != 'default':
            profiles = self.raw_config.get('profiles', {})
            if self.profile in profiles:
                profile_exclude = profiles[self.profile].get('exclude') or {}
                for key in exclusions.keys():
                    exclusions[key].extend(profile_exclude.get(key) or [])
        
        return exclusions
    
    def should_exclude_account(self, account_id: str) -> bool:
        """Return True if this account ID is in the exclusion list."""
        excluded_accounts = {str(a) for a in self.get_exclusions().get('accounts', [])}
        return str(account_id) in excluded_accounts

    def should_exclude_region(self, region: str) -> bool:
        """Return True if this region is in the exclusion list."""
        excluded_regions = self.get_exclusions().get('regions', [])
        return region in excluded_regions

    def should_exclude_service(self, service: str) -> bool:
        """Return True if this service is in the exclusion list.

        Comparison ignores case and '_'/'-', so 'public_exposure' in kosty.yaml
        matches the registry's 'PublicExposure'.
        """
        wanted = normalize_service_name(service)
        return any(normalize_service_name(s) == wanted
                   for s in self.get_exclusions().get('services', []))
    
    def should_exclude_arn(self, arn: str) -> bool:
        """Return True if the ARN matches any exclusion pattern.

        Patterns support fnmatch wildcards, e.g.:
          arn:aws:ec2:us-east-1:*:instance/i-*
        """
        excluded_arns = self.get_exclusions().get('arns', [])
        for pattern in excluded_arns:
            if fnmatch.fnmatch(arn, pattern):
                return True
        return False
    
    def should_exclude_by_tags(self, resource_tags: List[Dict[str, str]]) -> bool:
        """Return True if any exclusion tag rule matches the resource's tags.

        Supports both 'Key'/'Value' (AWS SDK format) and 'key'/'value'
        (lowercase, used in some internal representations).
        A rule with no value matches any tag with the right key.
        """
        if not resource_tags:
            return False
        
        excluded_tags = self.get_exclusions().get('tags', [])
        if not excluded_tags:
            return False
        
        for excluded_tag in excluded_tags:
            if not isinstance(excluded_tag, dict):
                continue
            
            key = excluded_tag.get('key')
            value = excluded_tag.get('value')
            
            if not key:
                continue
            
            for resource_tag in resource_tags:
                tag_key = resource_tag.get('Key') or resource_tag.get('key')
                tag_value = resource_tag.get('Value') or resource_tag.get('value')
                
                if tag_key == key:
                    if value is None:
                        return True
                    if tag_value == value:
                        return True
        
        return False
    
    def merge_with_cli_args(self, cli_args: Dict[str, Any]) -> Dict[str, Any]:
        """Return a merged config dict with CLI args taking priority over file config.

        None values in cli_args are ignored so unset CLI flags don't
        accidentally override a value the user set in kosty.yaml.
        """
        merged = self.config.copy()
        for key, value in cli_args.items():
            if value is not None:
                merged[key] = value
        return merged
    
    def get_all_profiles(self) -> List[str]:
        """Return all profile names defined in the config file, including 'default'."""
        profiles = ['default']
        if isinstance(self.raw_config.get('profiles'), dict):
            profiles.extend(self.raw_config['profiles'].keys())
        return profiles
    
    def get_aws_session(self) -> boto3.Session:
        """Build a boto3 Session from the profile's auth configuration.

        Priority: role_arn (AssumeRole) > aws_profile > default credential chain.
        MFA is prompted interactively when mfa_serial is set — this is intentional,
        Kosty is a CLI tool not a daemon.
        """
        role_arn = self.get('role_arn')
        aws_profile = self.get('aws_profile')
        mfa_serial = self.get('mfa_serial')
        duration = self.get('duration_seconds', 3600)
        
        if role_arn:
            mfa_token = None
            if mfa_serial:
                # Profiles authenticate in parallel threads (`--profiles`);
                # serialise prompts so tokens cannot be typed into the wrong one.
                with _MFA_PROMPT_LOCK:
                    mfa_token = input(f"🔐 Enter MFA token for {mfa_serial} (profile {self.profile}): ")

            # aws_profile, when set, supplies the credentials used to assume
            # the role (it used to be ignored). STS is called in the first
            # configured region so GovCloud / China endpoints resolve.
            base = boto3.Session(profile_name=aws_profile) if aws_profile else boto3.Session()
            regions = self.config.get('regions') or []
            sts_region = regions[0] if isinstance(regions, list) and regions else None
            sts = base.client('sts', region_name=sts_region) if sts_region else base.client('sts')

            assume_role_params = {
                'RoleArn': role_arn,
                'RoleSessionName': role_session_name(self.profile),
                'DurationSeconds': duration
            }

            if mfa_serial and mfa_token:
                assume_role_params['SerialNumber'] = mfa_serial
                assume_role_params['TokenCode'] = mfa_token

            try:
                response = sts.assume_role(**assume_role_params)
                config_file = self._find_config_file() or 'no config file'
                print(f"🔑 Auth: AssumeRole → {role_arn}", file=sys.stderr)
                print(f"   Config: {config_file} | Profile: {self.profile}", file=sys.stderr)
                return boto3.Session(
                    aws_access_key_id=response['Credentials']['AccessKeyId'],
                    aws_secret_access_key=response['Credentials']['SecretAccessKey'],
                    aws_session_token=response['Credentials']['SessionToken'],
                    region_name=sts_region,
                )
            except Exception as e:
                config_file = self._find_config_file() or 'No config file'
                print(f"\nError: Failed to assume role", file=sys.stderr)
                print(f"  Profile: {self.profile}", file=sys.stderr)
                print(f"  Config: {config_file}", file=sys.stderr)
                print(f"  Role ARN: {role_arn}", file=sys.stderr)
                print(f"  Reason: {_summarize_auth_error(e)}", file=sys.stderr)
                print("\nCannot proceed without valid role access. Aborting.\n", file=sys.stderr)
                raise AuthenticationError(
                    f"profile '{self.profile}': failed to assume {role_arn}: {_summarize_auth_error(e)}") from e
        
        elif aws_profile:
            try:
                session = boto3.Session(profile_name=aws_profile)
                config_file = self._find_config_file() or 'no config file'
                print(f"🔑 Auth: AWS profile '{aws_profile}'", file=sys.stderr)
                print(f"   Config: {config_file} | Profile: {self.profile}", file=sys.stderr)
                return session
            except Exception as e:
                config_file = self._find_config_file() or 'No config file'
                print(f"\nError: Failed to use AWS profile", file=sys.stderr)
                print(f"  Profile: {self.profile}", file=sys.stderr)
                print(f"  Config: {config_file}", file=sys.stderr)
                print(f"  AWS Profile: {aws_profile}", file=sys.stderr)
                print(f"  Reason: {_summarize_auth_error(e)}", file=sys.stderr)
                print(f"\nMake sure '{aws_profile}' exists in ~/.aws/credentials or ~/.aws/config\n", file=sys.stderr)
                raise AuthenticationError(
                    f"profile '{self.profile}': AWS profile '{aws_profile}' unusable: {_summarize_auth_error(e)}") from e
        
        else:
            config_file = self._find_config_file() or 'no config file'
            print(f"🔑 Auth: default credential chain", file=sys.stderr)
            print(f"   Config: {config_file} | Profile: {self.profile}", file=sys.stderr)
            return boto3.Session()
