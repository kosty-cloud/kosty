"""Session proxy that wires build_boto_config into client creation.

The ~150 check functions call ``session.client('svc', region_name=region)``
directly on a raw boto3 Session, so the botocore Config built by
``build_boto_config`` (connect/read timeouts, retries) never reached the
clients. Wrapping the session once at the engine's per-check boundary lets
those timeouts take effect without touching any check.

The proxy only injects ``config=`` when the caller did not pass one, and
delegates every other attribute (get_credentials, region_name, the sts client
used by session_utils.get_account_id, ...) straight to the wrapped session.
"""

from typing import Any

from kosty.core.config import build_boto_config


class TimeoutClientSession:
    """Wrap a boto3 Session so .client() gets the configured botocore Config.

    All attribute access other than ``client`` is delegated to the wrapped
    session, so the proxy is a transparent stand-in anywhere a boto3 Session
    is expected.
    """

    def __init__(self, session: Any, config_manager: Any = None):
        self._session = session
        self._config_manager = config_manager

    def client(self, *args, **kwargs):
        """Create a client, injecting the timeout Config unless one was given."""
        from kosty.providers.aws.error_utils import observe_aws_answers
        if 'config' not in kwargs:
            kwargs['config'] = build_boto_config(self._config_manager, _profile_retry_mode(self._session),
                                                 aws_max_attempts=_aws_max_attempts_set(self._session))
        client = self._session.client(*args, **kwargs)
        observe_aws_answers(client)   # a scan AWS answered nothing of exits 5 (engine)
        return client

    def __getattr__(self, name: str) -> Any:
        """Delegate any other attribute to the wrapped session."""
        return getattr(self._session, name)


def _profile_retry_mode(session: Any):
    """``retry_mode`` of the session's AWS profile (~/.aws/config), or None.

    An explicit Config overrides the profile, so it is read here and passed on
    rather than lost behind kosty's 'standard' default.
    """
    try:
        value = session._session.get_scoped_config().get('retry_mode')
    except Exception:
        return None
    return value if isinstance(value, str) else None


def _aws_max_attempts_set(session: Any) -> bool:
    """True when AWS_MAX_ATTEMPTS or the session profile's max_attempts is set."""
    import os
    if os.environ.get('AWS_MAX_ATTEMPTS'):
        return True
    try:
        value = session._session.get_scoped_config().get('max_attempts')
    except Exception:
        return False
    return isinstance(value, (str, int)) and str(value).strip() != ''


def _retry_scope(session: Any, key: str):
    """(scoped AWS config of *session*, "in AWS profile '<name>' (<file>)"), the file being the
    one botocore read *key* from: it merges the shared credentials file's [<name>] block over
    the config file's [profile <name>] (botocore Session.full_config), so a key written in the
    credentials file is read from there, even when the config file has it too."""
    try:
        scoped = session._session.get_scoped_config()
    except Exception:   # noqa: BLE001 - a missing profile fails as a credentials error
        scoped = {}
    name = getattr(session, 'profile_name', None) or 'default'
    try:
        from botocore.configloader import raw_config_parse
        in_credentials = key in (raw_config_parse(session._session.get_config_variable('credentials_file'))
                                 .get(name) or {})
    except Exception:   # noqa: BLE001 - no credentials file (or unreadable now): the config file's
        in_credentials = False
    return scoped, f"in AWS profile '{name}' ({'AWS credentials file' if in_credentials else 'AWS config file'})"


def _modes() -> str:
    from kosty.core.config import _RETRY_MODES
    return ', '.join(_RETRY_MODES[:-1]) + ' or ' + _RETRY_MODES[-1]


def retry_settings_problems(session: Any, config_manager: Any = None) -> list:
    """The AWS retry settings botocore refuses in kosty's clients of *session*, one line each
    (empty when none), refused before any client is made: botocore raises on them
    (InvalidRetryModeError, ValueError) for every client, so 3.13.0 failed every check of a
    "completed" scan (exit 1), or the AssumeRole of kosty.yaml role_arn ("Failed to assume
    role", exit 3).

    As build_boto_config passes them: the mode is AWS_RETRY_MODE when set (passed as is);
    the attempts are botocore's own (AWS_MAX_ATTEMPTS, else the profile's max_attempts, an
    int of at least 1) unless kosty.yaml sets max_retries explicitly, which replaces them
    (botocore Config: total_max_attempts). An invalid profile retry_mode is not refused:
    kosty passes a mode of its own in its place, which botocore accepts
    (ignored_profile_retry_mode warns). The values allowed are the AWS SDKs and Tools
    Reference Guide's ("Retry behavior": retry_mode legacy, standard or adaptive;
    max_attempts, the attempts in all).
    """
    import os
    from kosty.core.config import _RETRY_MODES
    scoped, where = _retry_scope(session, 'max_attempts')
    problems = []
    mode = os.environ.get('AWS_RETRY_MODE')
    if mode and mode not in _RETRY_MODES:   # empty: unset, as build_boto_config reads it
        problems.append(f"AWS_RETRY_MODE is {mode!r}: the retry modes are {_modes()} (as written, lower case)")
    explicit = config_manager is not None and 'max_retries' in (getattr(config_manager, 'file_config', None) or {})
    if not explicit and _aws_max_attempts_set(session):
        # botocore reads the value then: the environment's when set, even empty
        if 'AWS_MAX_ATTEMPTS' in os.environ:
            value, name = os.environ['AWS_MAX_ATTEMPTS'], 'AWS_MAX_ATTEMPTS'
        else:
            value, name = scoped.get('max_attempts'), f"max_attempts {where}"
        try:
            valid = int(value) >= 1   # botocore: int(), then total_max_attempts >= 1
        except (TypeError, ValueError):
            valid = False
        if not valid:
            problems.append(f"{name} is {value!r}: it must be a whole number of attempts, 1 or more"
                            " (or set max_retries in kosty.yaml)")
    return problems


def proxy_settings_problems(session: Any, regions: Any = None) -> list:
    """The proxy environment variables botocore cannot use for kosty's AWS calls, one line each
    (empty when none): HTTPS_PROXY=http://[bad (an unclosed IPv6 bracket), a port that is no
    number, an unencoded '/' in the password ... botocore reads them at each request and raises
    HTTPClientError ("Invalid IPv6 URL", "Failed to parse"); at the startup STS call that is no
    credentials problem, so 3.13.0 scanned on and every check failed with it (exit 1), nothing
    naming the variable.

    Both proxies botocore reads are checked, as urllib picks them (the lower-case variable wins:
    urllib.request.getproxies_environment; an upper-case one it shadows is never read), when
    botocore would use them for one of kosty's requests (_proxy_used): lot 186 checked only the
    proxy of the startup STS endpoint, so with STS alone in NO_PROXY every other service still
    failed on the proxy, its urllib3 error quoting the user info (lot 188). Checked as botocore
    uses them (httpsession: ProxyConfiguration.proxy_url_for, then the proxy's connection
    manager), and refused when urllib3 parses them but they cannot work (_refuse_unusable_proxy).
    No request is sent. Nothing is checked when no HTTP(S)_PROXY variable is set (no client made)."""
    import os
    from urllib.request import getproxies_environment
    from botocore.httpsession import ProxyConfiguration
    if not any(name.lower() in ('http_proxy', 'https_proxy') for name in os.environ):
        return []
    try:
        # the session's own HTTP client (its proxy settings: proxy_ca_bundle ...), no request
        http = session.client('sts')._endpoint.http_session
    except Exception:  # noqa: BLE001 - no client (said when the session is used), or another botocore
        return []
    proxies = getproxies_environment()
    targets = _proxy_targets(session, regions)
    problems = []
    for scheme in ('https', 'http'):
        raw = proxies.get(scheme)
        if not raw or not _proxy_used(scheme, targets):
            continue
        try:
            proxy_url = ProxyConfiguration({scheme: raw}).proxy_url_for(f'{scheme}://sts.amazonaws.com')
            http._get_connection_manager(f'{scheme}://sts.amazonaws.com', proxy_url)
            _refuse_unusable_proxy(raw, proxy_url)
        except ValueError as exc:   # urlparse's, and urllib3's LocationParseError
            problems.append(_proxy_problem(scheme, raw, exc))
    return problems


# botocore's instance metadata endpoint (utils.InstanceMetadataFetcher, the IMDS credentials of an
# instance role): it reads the environment proxies for it (get_environ_proxies); the container
# credentials fetcher reads none.
_IMDS_URL = 'http://169.254.169.254/'


def _proxy_targets(session: Any, regions: Any = None) -> list:
    """The URLs botocore may send kosty's requests to, as far as proxies go: in the session's region,
    the STS, EC2 and S3 endpoints; the global endpoints of its partition (IAM; the global STS when the
    partition has one: _global_sts); the EC2 endpoint of every other scanned region (*regions*: review of lot 188, a
    NO_PROXY of the first region's hosts, `.us-east-1.amazonaws.com`, let a malformed proxy through);
    the endpoint URLs set in the environment or the AWS profile (botocore's clients read them); and
    the instance metadata endpoint unless AWS_EC2_METADATA_DISABLED (instance role credentials:
    botocore fetches them through HTTP_PROXY)."""
    import os
    # a session without region (the AssumeRole base session of role_arn): the scan's first region,
    # not us-east-1, whose partition may not be the scan's (review 3 of lot 188)
    region = getattr(session, 'region_name', None) or next(iter(regions or []), None) or 'us-east-1'
    clients = [(service, region) for service in ('sts', 'ec2', 's3', 'iam')]
    clients += [('ec2', other) for other in dict.fromkeys(regions or []) if isinstance(other, str) and other != region]
    urls = []
    for service, where in clients:
        try:
            urls.append(session.client(service, region_name=where)._endpoint.host)
        except Exception:  # noqa: BLE001 - a client botocore cannot make: said when the session is used
            continue
    global_sts = _global_sts(session, region)
    if global_sts:
        urls.append(global_sts)
    # (the clients above already use AWS_ENDPOINT_URL and the AWS profile's endpoint_url; another
    # service's own endpoint URL is only in its variable)
    urls += [value for name, value in os.environ.items() if name.startswith('AWS_ENDPOINT_URL') and value]
    if os.environ.get('AWS_EC2_METADATA_DISABLED', 'false').lower() != 'true':
        urls.append(os.environ.get('AWS_EC2_METADATA_SERVICE_ENDPOINT') or _IMDS_URL)
    return urls


def _global_sts(session: Any, region: str):
    """The URL of the global STS endpoint of *region*'s partition, as botocore resolves it for an STS
    client, or None when the partition has none. botocore's endpoint data gives STS a partition
    endpoint in the aws partition only (`aws-global`, sts.amazonaws.com: botocore's STS clients
    without a region, such as the credential providers of a session without one, and
    sts_regional_endpoints=legacy call it); none in aws-cn, aws-us-gov, the iso partitions or
    aws-eusc. Resolved through a client, so an endpoint URL that sends STS elsewhere
    (AWS_ENDPOINT_URL, AWS_ENDPOINT_URL_STS, a profile's endpoint_url) is what botocore calls in its
    place. 737934c probed sts.amazonaws.com unless the region started with cn-, us-gov- or us-iso:
    a malformed proxy NO_PROXY bypassed for every endpoint of an eu-isoe-west-1 or eusc-de-east-1
    scan, or of a scan sent to an endpoint URL, was refused (lot 191)."""
    from kosty.providers.aws.arn_utils import partition_of
    try:
        partitions = session._loader.load_data('endpoints')['partitions']   # the boto3 session's data loader
        partition = next(p for p in partitions if p.get('partition') == partition_of(region))
        global_region = (partition.get('services', {}).get('sts') or {}).get('partitionEndpoint')
        return session.client('sts', region_name=global_region)._endpoint.host if global_region else None
    except Exception:  # noqa: BLE001 - no endpoint data or client: none probed (the regional STS is)
        return None


def _proxy_used(scheme: str, targets: list) -> bool:
    """True when botocore would send one of *targets* of *scheme* through the environment proxy:
    NO_PROXY (botocore.utils.should_bypass_proxies) bypasses none of them. A proxy NO_PROXY bypasses
    for every AWS endpoint kosty calls (`*`, `.amazonaws.com`) is never used: 3.13.0 ran with it, and
    so does kosty (review of lot 188)."""
    from urllib.parse import urlparse
    from botocore.utils import should_bypass_proxies
    return any(urlparse(url).scheme == scheme and not should_bypass_proxies(url) for url in targets)


def _refuse_unusable_proxy(raw: str, proxy_url: str) -> None:
    """ValueError for a proxy value urllib3 parses (its proxy manager is built) but that cannot work:
    a scheme botocore does not read (`socks5://host`, `HTTP://host`: ProxyConfiguration prefixes
    "http://" to anything not starting with "http:", "https:" or "//", so the scheme's name became
    the host; decided from the value itself: `http://proxy:3128//` is used as written, review of
    lot 188), no host (`http://:3128`, HTTPS_PROXY=http://$PROXY_HOST:3128 with PROXY_HOST unset;
    urllib3 fails at each request, "No host specified": every check failed, exit 1, nothing named
    the variable, lot 188), or port 0."""
    from urllib3.util import parse_url
    if '://' in raw and not raw.startswith(('http:', 'https:', '//')):
        raise ValueError('a scheme botocore does not read: it uses http:// and https:// proxies, written in lower case')
    parsed = parse_url(proxy_url)   # as the proxy manager read it
    if not parsed.host:
        raise ValueError('no host')
    if parsed.port == 0:
        raise ValueError('port 0')


def _proxy_problem(scheme: str, raw: str, exc: Exception) -> str:
    """The line naming the *scheme* proxy variable whose value *raw* botocore cannot use."""
    import os
    from kosty.core.config import _shown
    # urllib reads the lower-case variable first (urllib.request.getproxies_environment)
    names = sorted((name for name in os.environ if name.lower() == f'{scheme}_proxy' and os.environ[name] == raw),
                   key=lambda name: name != name.lower())
    name = names[0] if names else f'{scheme.upper()}_PROXY'
    if '@' in raw:
        # user info (a password): never echoed, nor urllib3's reason, which quotes it
        # ("'alice:S3cr3t' is not a valid host or port" for a '/' in the password).
        # Everything after the scheme is masked: a password may itself hold an unencoded '@',
        # so the text after the last '@' is not known to be the host (review of lot 186).
        masked = (raw.split('://', 1)[0] + '://' if '://' in raw else '') + '***'
        return (f"{name} is {_shown(masked, quote=True)}: not a proxy URL botocore can use; write"
                f" http://host:port (percent-encode special characters of the user name / password:"
                f" %2F, %23, %40), or unset it")
    reason = _shown(' '.join(str(exc).split()) or type(exc).__name__)
    return (f"{name} is {_shown(raw, quote=True)}: not a proxy URL botocore can use ({reason});"
            f" write http://host:port, or unset it")


def ignored_profile_retry_mode(session: Any):
    """The warning for an AWS profile retry_mode kosty cannot use (not legacy, standard or
    adaptive), or None. build_boto_config puts `standard` in its place (AWS_RETRY_MODE, when
    set, wins over the profile anyway): the run goes on as in 3.13.0, which said nothing."""
    import os
    from kosty.core.config import _RETRY_MODES
    if os.environ.get('AWS_RETRY_MODE'):
        return None   # the profile's mode is not read
    scoped, where = _retry_scope(session, 'retry_mode')
    mode = scoped.get('retry_mode')
    if isinstance(mode, str) and mode and mode not in _RETRY_MODES:
        return (f"retry_mode {where} is {mode!r}, not a retry mode ({_modes()}, in lower case):"
                " kosty uses 'standard'")
    return None


def wrap_session(session: Any, config_manager: Any = None) -> Any:
    """Return a TimeoutClientSession wrapping session, idempotently.

    An already-wrapped session is returned unchanged so org-mode assumed
    sessions and the sts client inside get_account_id are never double-wrapped.
    """
    if isinstance(session, TimeoutClientSession):
        return session
    return TimeoutClientSession(session, config_manager)
