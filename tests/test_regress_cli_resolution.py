"""Regression tests: how CLI flags, group flags and kosty.yaml combine.

Offline: the AWS session is a MagicMock, and the scan itself is replaced by a
recorder, so these tests only observe the *resolved* scan parameters (regions,
workers, organization, role, check kwargs) each command hands to the engine.

Precedence under test (highest first):
  1. option given on the command        (kosty ec2 audit --region X)
  2. option given on the group          (kosty --region X ec2 audit)
  3. named profile block in kosty.yaml
  4. 'default' block in kosty.yaml
  5. built-in default
"""

from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from kosty.core.models import ScanResult


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

class _Recorder:
    """Stands in for kosty.cli.utils._run_scan and records each call."""

    def __init__(self):
        self.calls = []

    def __call__(self, session, reg_list, workers, config_manager, org, debug=False, **kwargs):
        self.calls.append({
            'regions': list(reg_list), 'workers': workers, 'org': dict(org),
            'config_manager': config_manager, 'kwargs': kwargs,
        })
        return ScanResult()

    @property
    def last(self):
        assert self.calls, "the scan was never started"
        return self.calls[-1]


def _write_config(tmp_path, text):
    path = tmp_path / "kosty.yaml"
    path.write_text(text)
    return str(path)


def run_service_cmd(args, config_path=None, group_args=()):
    """Invoke a per-service command with the scan recorded instead of run."""
    from kosty.cli import cli
    recorder = _Recorder()
    argv = list(group_args)
    if config_path:
        argv = ["--config-file", config_path] + argv
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=MagicMock()), \
            patch("kosty.cli.utils._run_scan", recorder), \
            patch("kosty.cli.utils._output_findings"):
        outcome = CliRunner().invoke(cli, argv + list(args))
    return outcome, recorder


class _ScannerRecorder:
    """Stands in for EngineScanner in `kosty audit` and records its init args."""

    def __init__(self):
        self.inits = []

    def __call__(self, organization, regions, max_workers, cross_account_role='OrganizationAccountAccessRole',
                 org_admin_account_id=None, **kwargs):
        self.inits.append({'organization': organization, 'regions': list(regions),
                           'max_workers': max_workers, 'cross_account_role': cross_account_role,
                           'org_admin_account_id': org_admin_account_id, **kwargs})
        scanner = MagicMock()

        async def _scan():
            reporter = MagicMock()
            reporter.results = {}
            reporter.generate_summary_report.return_value = "summary"
            return reporter

        scanner.run_comprehensive_scan.side_effect = _scan
        return scanner

    @property
    def last(self):
        assert self.inits, "kosty audit never built a scanner"
        return self.inits[-1]


def run_audit(args, config_path=None, group_args=()):
    from kosty.cli import cli
    recorder = _ScannerRecorder()
    argv = list(group_args)
    if config_path:
        argv = ["--config-file", config_path] + argv
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=MagicMock()), \
            patch("kosty.core.engine_scanner.EngineScanner", recorder):
        outcome = CliRunner().invoke(cli, argv + ["audit"] + list(args))
    return outcome, recorder


@pytest.fixture
def no_local_config(tmp_path, monkeypatch):
    """Run from an empty directory with no ~/.kosty config so defaults apply."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    return tmp_path


# --------------------------------------------------------------------------
# --region
# --------------------------------------------------------------------------

def test_region_flag_is_used_without_config(no_local_config):
    """Bug: --region was ignored because DEFAULT_CONFIG['regions'] always won.
    Expected: `kosty ec2 audit --region eu-west-3` scans eu-west-3 only."""
    outcome, rec = run_service_cmd(["ec2", "audit", "--region", "eu-west-3"])
    assert outcome.exit_code == 0, outcome.output
    assert rec.last['regions'] == ["eu-west-3"]


def test_region_flag_beats_config_regions(tmp_path):
    """Bug: with `regions:` in kosty.yaml, --region was silently ignored.
    Expected: an explicit --region wins over the config list."""
    cfg = _write_config(tmp_path, "default:\n  regions: [eu-west-1, us-east-2]\n")
    outcome, rec = run_service_cmd(["ec2", "audit", "--region", "eu-west-3"], cfg)
    assert outcome.exit_code == 0, outcome.output
    assert rec.last['regions'] == ["eu-west-3"]


def test_regions_flag_still_works(tmp_path):
    cfg = _write_config(tmp_path, "default:\n  regions: [eu-west-1]\n")
    outcome, rec = run_service_cmd(["ec2", "audit", "--regions", "us-west-2, ap-south-1"], cfg)
    assert outcome.exit_code == 0, outcome.output
    assert rec.last['regions'] == ["us-west-2", "ap-south-1"]


def test_config_regions_used_when_no_flag(tmp_path):
    cfg = _write_config(tmp_path, "default:\n  regions: [eu-west-1, us-east-2]\n")
    outcome, rec = run_service_cmd(["ec2", "audit"], cfg)
    assert outcome.exit_code == 0, outcome.output
    assert rec.last['regions'] == ["eu-west-1", "us-east-2"]


def test_default_region_without_flag_or_config(no_local_config):
    outcome, rec = run_service_cmd(["ec2", "audit"])
    assert outcome.exit_code == 0, outcome.output
    assert rec.last['regions'] == ["us-east-1"]


def test_full_audit_honours_region_flag(tmp_path):
    """Bug: `kosty audit --region X` scanned the config/default regions instead.
    Expected: the scanner is built with [X]."""
    cfg = _write_config(tmp_path, "default:\n  regions: [eu-west-1]\n")
    outcome, rec = run_audit(["--region", "eu-west-3"], cfg)
    assert outcome.exit_code == 0, outcome.output
    assert rec.last['regions'] == ["eu-west-3"]


def test_recent_regions_are_accepted(tmp_path):
    """Bug: the hard-coded VALID_REGIONS list rejected real regions (eu-south-1,
    il-central-1, ...), which then silently fell back to default credentials.
    Expected: any well-formed region name validates."""
    cfg = _write_config(tmp_path, "default:\n  regions: [eu-south-1, il-central-1, ap-southeast-5]\n")
    outcome, rec = run_service_cmd(["ec2", "audit"], cfg)
    assert outcome.exit_code == 0, outcome.output
    assert rec.last['regions'] == ["eu-south-1", "il-central-1", "ap-southeast-5"]


# --------------------------------------------------------------------------
# kosty.yaml values must not be overridden by CLI *defaults*
# --------------------------------------------------------------------------

def test_yaml_organization_true_is_honoured_by_audit(tmp_path):
    """Bug: --organization defaulted to False, which overrode `organization: true`.
    Expected: the yaml value applies when the flag is not given."""
    cfg = _write_config(tmp_path, "default:\n  organization: true\n")
    outcome, rec = run_audit([], cfg)
    assert outcome.exit_code == 0, outcome.output
    assert rec.last['organization'] is True


def test_yaml_organization_true_is_honoured_by_service_command(tmp_path):
    cfg = _write_config(tmp_path, "default:\n  organization: true\n")
    outcome, rec = run_service_cmd(["ec2", "audit"], cfg)
    assert outcome.exit_code == 0, outcome.output
    assert rec.last['org']['organization'] is True


def test_no_organization_flag_overrides_yaml(tmp_path):
    cfg = _write_config(tmp_path, "default:\n  organization: true\n")
    outcome, rec = run_service_cmd(["ec2", "audit", "--no-organization"], cfg)
    assert outcome.exit_code == 0, outcome.output
    assert rec.last['org']['organization'] is False


def test_yaml_profile_organization_is_honoured(tmp_path):
    cfg = _write_config(tmp_path, "default: {}\nprofiles:\n  prod:\n    organization: true\n")
    outcome, rec = run_audit(["--profile", "prod"], cfg)
    assert outcome.exit_code == 0, outcome.output
    assert rec.last['organization'] is True


def test_yaml_workers_and_role_are_honoured(tmp_path):
    """Bug: --max-workers (5) and --cross-account-role defaults always won.
    Expected: kosty.yaml values apply when the flags are not given."""
    cfg = _write_config(tmp_path, "default:\n  max_workers: 20\n  cross_account_role: MyAuditRole\n")
    outcome, rec = run_service_cmd(["s3", "audit"], cfg)
    assert outcome.exit_code == 0, outcome.output
    assert rec.last['workers'] == 20
    assert rec.last['org']['cross_account_role'] == "MyAuditRole"


def test_cli_workers_beat_yaml(tmp_path):
    cfg = _write_config(tmp_path, "default:\n  max_workers: 20\n")
    outcome, rec = run_service_cmd(["s3", "audit", "--max-workers", "3"], cfg)
    assert outcome.exit_code == 0, outcome.output
    assert rec.last['workers'] == 3


# --------------------------------------------------------------------------
# group-level options
# --------------------------------------------------------------------------

def test_group_options_reach_subcommands(no_local_config):
    """Bug: `kosty --region X --max-workers N --organization s3 audit` ignored
    the group options. Expected: they apply when the subcommand does not set them."""
    outcome, rec = run_service_cmd(
        ["s3", "audit"],
        group_args=["--region", "eu-west-3", "--max-workers", "9", "--organization",
                    "--cross-account-role", "Auditor"],
    )
    assert outcome.exit_code == 0, outcome.output
    assert rec.last['regions'] == ["eu-west-3"]
    assert rec.last['workers'] == 9
    assert rec.last['org']['organization'] is True
    assert rec.last['org']['cross_account_role'] == "Auditor"


def test_subcommand_option_beats_group_option(no_local_config):
    outcome, rec = run_service_cmd(
        ["s3", "audit", "--region", "us-west-2"], group_args=["--region", "eu-west-3"])
    assert outcome.exit_code == 0, outcome.output
    assert rec.last['regions'] == ["us-west-2"]


def test_group_options_reach_full_audit(no_local_config):
    outcome, rec = run_audit([], group_args=["--region", "eu-west-3", "--max-workers", "7"])
    assert outcome.exit_code == 0, outcome.output
    assert rec.last['regions'] == ["eu-west-3"]
    assert rec.last['max_workers'] == 7


def test_all_with_subcommand_is_rejected(no_local_config):
    """Bug: `kosty --all s3 audit` ran the full audit and then the subcommand.
    Expected: a usage error, nothing scanned."""
    from kosty.cli import cli
    recorder = _ScannerRecorder()
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=MagicMock()), \
            patch("kosty.core.engine_scanner.EngineScanner", recorder), \
            patch("kosty.cli.utils._run_scan") as service_scan:
        outcome = CliRunner().invoke(cli, ["--all", "s3", "audit"])
    assert outcome.exit_code == 2
    assert recorder.inits == []
    service_scan.assert_not_called()


def test_all_runs_full_audit_once_with_yaml_values(tmp_path):
    """Bug: --all forwarded the group defaults (5 workers), discarding kosty.yaml."""
    cfg = _write_config(tmp_path, "default:\n  max_workers: 12\n  regions: [eu-west-1]\n")
    from kosty.cli import cli
    recorder = _ScannerRecorder()
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=MagicMock()), \
            patch("kosty.core.engine_scanner.EngineScanner", recorder):
        outcome = CliRunner().invoke(cli, ["--config-file", cfg, "--all"])
    assert outcome.exit_code == 0, outcome.output
    assert len(recorder.inits) == 1
    assert recorder.last['max_workers'] == 12
    assert recorder.last['regions'] == ["eu-west-1"]


# --------------------------------------------------------------------------
# validation and failures must stop the run (no silent fallback)
# --------------------------------------------------------------------------

def test_invalid_config_aborts_instead_of_scanning_default_account(tmp_path):
    """Bug: a config validation error fell back to boto3.Session() and scanned the
    caller's default account, reporting 'No issues found' with exit code 0.
    Expected: non-zero exit, no scan."""
    cfg = _write_config(tmp_path, "default:\n  role_arn: arn:aws:iam::111111111111:role/x\n  max_workers: -4\n")
    outcome, rec = run_service_cmd(["ec2", "audit"], cfg)
    assert outcome.exit_code != 0
    assert rec.calls == []


def test_missing_config_file_aborts(tmp_path):
    outcome, rec = run_service_cmd(["ec2", "audit"], str(tmp_path / "nope.yaml"))
    assert outcome.exit_code != 0
    assert rec.calls == []


def test_missing_config_file_aborts_full_audit(tmp_path):
    outcome, rec = run_audit([], str(tmp_path / "nope.yaml"))
    assert outcome.exit_code != 0
    assert rec.inits == []


def test_unknown_profile_aborts(tmp_path):
    """Bug: a typo in --profile only warned and then scanned with 'default'."""
    cfg = _write_config(tmp_path, "default: {}\nprofiles:\n  prod: {}\n")
    outcome, rec = run_service_cmd(["ec2", "audit", "--profile", "prdo"], cfg)
    assert outcome.exit_code != 0
    assert "prdo" in outcome.output
    assert rec.calls == []


@pytest.mark.parametrize("text", [
    "default:\n",
    "default:\n  regions: [us-east-1]\nexclude:\n",
    "default: {}\nprofiles:\n  prod:\n",
])
def test_empty_yaml_blocks_are_accepted(tmp_path, text):
    """Bug: an empty `default:`, `exclude:` or profile block (YAML null) raised
    TypeError/AttributeError, which per-service commands hid behind a fallback."""
    cfg = _write_config(tmp_path, text)
    args = ["ec2", "audit"] + (["--profile", "prod"] if "prod" in text else [])
    outcome, rec = run_service_cmd(args, cfg)
    assert outcome.exit_code == 0, outcome.output
    assert rec.calls


@pytest.mark.parametrize("value", ["0", "-1", "201"])
def test_max_workers_out_of_range_is_a_usage_error(no_local_config, value):
    """Bug: --max-workers 0 crashed with a ValueError traceback from ThreadPoolExecutor."""
    outcome, rec = run_service_cmd(["ec2", "audit", "--max-workers", value])
    assert outcome.exit_code == 2
    assert rec.calls == []


# --------------------------------------------------------------------------
# thresholds
# --------------------------------------------------------------------------

def test_service_command_without_flag_does_not_force_threshold(no_local_config):
    """Bug: per-command --days/--cpu-threshold defaults were always forwarded, so
    kosty.yaml `thresholds:` never applied to per-service commands.
    Expected: an unset flag is not forwarded at all."""
    outcome, rec = run_service_cmd(["ec2", "check-stopped-instances"])
    assert outcome.exit_code == 0, outcome.output
    assert 'days' not in rec.last['kwargs']


def test_service_command_flag_is_forwarded(no_local_config):
    outcome, rec = run_service_cmd(["ec2", "check-stopped-instances", "--days", "45"])
    assert outcome.exit_code == 0, outcome.output
    assert rec.last['kwargs']['days'] == 45


@pytest.mark.parametrize("args", [
    ["snapshots", "check-old-snapshots"],
    ["rds", "check-idle-instances"],
    ["ec2", "check-idle-instances"],
])
def test_standalone_checks_use_the_same_default_as_the_audit(no_local_config, args):
    """Bug: standalone defaults differed from the audit (snapshots 90 vs 30 days,
    RDS idle 14 vs 7). Expected: the check's own default applies in both paths."""
    outcome, rec = run_service_cmd(args)
    assert outcome.exit_code == 0, outcome.output
    assert 'days' not in rec.last['kwargs']
    assert 'cpu_threshold' not in rec.last['kwargs']


def test_ec2_audit_does_not_send_days_to_every_check(no_local_config):
    """Bug: `kosty ec2 audit` forwarded days=7 to every EC2 check, so the AMI-age
    check flagged AMIs older than 7 days (instead of 180).
    Expected: no generic days/cpu kwargs when the flags are not given."""
    outcome, rec = run_service_cmd(["ec2", "audit"])
    assert outcome.exit_code == 0, outcome.output
    kwargs = rec.last['kwargs']
    assert 'days' not in kwargs and 'cpu_threshold' not in kwargs
    assert not kwargs.get('check_overrides')


def test_ec2_audit_days_only_targets_stopped_and_idle(no_local_config):
    outcome, rec = run_service_cmd(["ec2", "audit", "--days", "10", "--cpu-threshold", "30"])
    assert outcome.exit_code == 0, outcome.output
    kwargs = rec.last['kwargs']
    assert 'days' not in kwargs and 'cpu_threshold' not in kwargs
    assert kwargs['check_overrides'] == {
        'aws-ec2-001': {'days': 10},
        'aws-ec2-002': {'days': 10},
        'aws-ec2-003': {'cpu_threshold': 30},
        'aws-ec2-013': {'cpu_threshold': 30},  # IMDSv1 + oversized uses the same threshold (lot 22)
    }


def test_ec2_security_audit_days_only_targets_ami_age(no_local_config):
    """Bug: security-audit sent days=180 to aws-ec2-012 too, so backups up to 180
    days old passed the 30-day backup check."""
    outcome, rec = run_service_cmd(["ec2", "security-audit", "--days", "90"])
    assert outcome.exit_code == 0, outcome.output
    assert rec.last['kwargs']['check_overrides'] == {'aws-ec2-009': {'days': 90}}


def test_engine_applies_check_overrides_to_the_named_check_only(clean_registry):
    from kosty.core.engine import ScanEngine
    from kosty.core.models import CheckMetadata, FindingType
    seen = {}

    def make(check_id):
        def check(session, region, days=180, **kwargs):
            seen[check_id] = days
            return []
        clean_registry._checks[check_id] = {
            'metadata': CheckMetadata(check_id=check_id, service="EC2", provider="aws",
                                      finding_type=FindingType.SECURITY),
            'func': check,
        }

    make("aws-ec2-001")
    make("aws-ec2-009")
    ScanEngine(max_workers=1).run_service(
        MagicMock(), ["us-east-1"], service="EC2",
        check_overrides={'aws-ec2-001': {'days': 10}})
    assert seen == {"aws-ec2-001": 10, "aws-ec2-009": 180}


def test_ai_audit_days_only_targets_idle_endpoints(no_local_config):
    from kosty.cli import cli
    calls = []

    def _scan(*a, **kwargs):
        calls.append(kwargs)
        return ScanResult()

    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=MagicMock()), \
            patch("kosty.cli.ai_commands._run_scan", side_effect=_scan):
        outcome = CliRunner().invoke(cli, ["ai", "audit", "--days", "21"])
    assert outcome.exit_code == 0, outcome.output
    assert calls and all('days' not in c for c in calls)
    assert all(c['check_overrides'] == {'aws-sagemaker-001': {'days': 21}} for c in calls)


def test_resolve_threshold_reads_yaml_when_flag_absent(tmp_path):
    from kosty.core.config import ConfigManager, resolve_threshold
    cm = ConfigManager(config_file=_write_config(tmp_path, "default: {}\nthresholds:\n  stopped_days: 30\n"))
    assert resolve_threshold({'config_manager': cm}, 'days', 'stopped_days', 7) == 30
    assert resolve_threshold({'config_manager': cm, 'days': None}, 'days', 'stopped_days', 7) == 30
    assert resolve_threshold({'config_manager': cm, 'days': 3}, 'days', 'stopped_days', 7) == 3
