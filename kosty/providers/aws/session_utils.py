"""Session utilities shared across all AWS plugins.

Centralizes the STS get_caller_identity call so it happens once per
boto3 session rather than once per check. With 151 checks running in
parallel, the naive approach would fire 151 identical STS calls.
"""

import hashlib
import threading
from typing import Any, Optional

_lock = threading.Lock()

# Cache keyed on account ID, not on credentials.
# Storing access keys as cache keys would leave live credential material
# in memory for the entire process lifetime — a risk if the process is
# dumped. Account IDs are non-sensitive 12-digit strings.
_cache: dict = {}
_partition_cache: dict = {}


def _session_key(session: Any) -> Optional[str]:
    """Return a cache key derived from the session's credentials, or None.

    The key is a truncated SHA-256 of the access key id (never the key itself),
    so two sessions of the same credentials share it and sessions of different
    accounts never do. It does not depend on the session object: the engine
    wraps the session in a new TimeoutClientSession for every check, and keying
    on id() both defeated the cache and, once a wrapper was garbage collected,
    let a wrapper of another account reuse the same id and inherit the wrong
    account id. Without credentials there is no key and nothing is cached.
    """
    try:
        creds = session.get_credentials()
    except Exception:
        return None
    if not creds:
        return None
    try:
        frozen = creds.get_frozen_credentials()
        access_key = frozen.access_key
    except Exception:
        access_key = getattr(creds, 'access_key', None)
    if not access_key:
        return None
    # (surrogatepass: a lone surrogate, a Latin-1 .env byte, raised UnicodeEncodeError here, before the
    # request kosty refuses with the credentials hint; lot 191)
    return hashlib.sha256(str(access_key).encode('utf-8', 'surrogatepass')).hexdigest()[:16]


def get_account_id(session: Any) -> str:
    """Return the AWS account ID for a session, cached per unique credential set.

    Keyed on resolved credentials rather than object id() to avoid stale
    cache hits after garbage collection reuses memory addresses.

    Args:
        session: A boto3.Session instance.

    Returns:
        12-digit AWS account ID string.
    """
    key = _session_key(session)
    if key is None:
        return _sts(session).get_caller_identity()['Account']
    if key in _cache:
        return _cache[key]

    with _lock:
        if key not in _cache:
            identity = _sts(session).get_caller_identity()
            _cache[key] = identity['Account']
            _partition_cache[key] = _arn_partition(identity.get('Arn', ''))
    return _cache[key]


def _arn_partition(arn: str) -> str:
    parts = str(arn).split(':')
    return parts[1] if len(parts) > 1 and parts[0] == 'arn' and parts[1] else 'aws'


def get_partition(session: Any) -> str:
    """Return the caller's AWS partition ('aws', 'aws-us-gov', 'aws-cn'), cached."""
    key = _session_key(session)
    if key is None:
        return _arn_partition(_sts(session).get_caller_identity().get('Arn', ''))
    if key in _partition_cache:
        return _partition_cache[key]
    with _lock:
        if key not in _partition_cache:
            identity = _sts(session).get_caller_identity()
            _cache.setdefault(key, identity['Account'])
            _partition_cache[key] = _arn_partition(identity.get('Arn', ''))
    return _partition_cache[key]


def _sts(session: Any):
    """STS client in the session's region when it has one.

    Without a region boto3 uses the global endpoint (sts.amazonaws.com), which
    rejects GovCloud and China credentials (InvalidClientTokenId).
    """
    from kosty.providers.aws.error_utils import refuse_html_pages
    region = getattr(session, 'region_name', None)
    sts = session.client('sts', region_name=region) if isinstance(region, str) and region else session.client('sts')
    refuse_html_pages(sts)   # a proxy's 200 page: GetCallerIdentityResult KeyError (exit 1)
    return sts


# Answers of STS GetCallerIdentity that mean "these keys are not valid".
_REJECTED_KEY_CODES = ('InvalidClientTokenId', 'SignatureDoesNotMatch', 'UnrecognizedClientException')


# Throttled or failing STS: not a refused role (the scan reports it, exit 5).
_TRANSIENT_STS_CODES = frozenset({
    'Throttling', 'ThrottlingException', 'RequestLimitExceeded', 'TooManyRequestsException',
    'RequestThrottled', 'RequestThrottledException', 'IDPCommunicationError',
    'ServiceUnavailable', 'ServiceUnavailableException', 'InternalFailure', 'InternalError',
})


def rejected_credentials(session: Any) -> str:
    """Why the credentials cannot be used ('' when they can, or when unsure).

    One GetCallerIdentity (cached and reused by every check). Rejected keys
    and expired or unusable credentials (ExpiredToken, an expired SSO login)
    return their error code or name. STS throttled, failing or unreachable
    after its retries raises AWSUnavailableError (exit 5 before the scan, as
    for a role_arn); other failures are left to the scan, which reports them.
    """
    from kosty.core.config import _sts_unavailable
    from kosty.core.exceptions import AWSUnavailableError
    from kosty.providers.aws.error_utils import (error_code, invalid_credential_parts, is_credential_error,
                                                 is_unavailable_error)
    if _resolved_credentials_invalid(session, invalid_credential_parts):
        return INVALID_CREDENTIAL_CHARACTER   # no request: refused before signing anyway (lot 191)
    try:
        get_account_id(session)
    except Exception as exc:
        _refuse_invalid_user_agent(exc)
        if _invalid_credential_character(exc):
            return INVALID_CREDENTIAL_CHARACTER
        code = error_code(exc)
        if code in _REJECTED_KEY_CODES:
            return code
        operation = str(getattr(exc, 'operation_name', '') or '')
        if (code and operation.startswith('AssumeRole') and code not in _TRANSIENT_STS_CODES
                and not is_unavailable_error(exc)):
            # The profile assumes a role (role_arn + source_profile in
            # ~/.aws/config) and STS refused it: GetCallerIdentity itself is
            # never denied by IAM.
            return f"{code} on {operation}"
        if is_credential_error(exc):
            return code or type(exc).__name__
        if _sts_unavailable(exc):
            # Left to the scan, every check called GetCallerIdentity again (it
            # is cached only once it answers) with its retries: a throttled
            # STS made `kosty audit` exit 5 after about 10 minutes. Every
            # check needs the account id (ARNs, findings), so nothing can be
            # scanned without it.
            raise AWSUnavailableError(describe_credentials_error(exc)[1]) from exc
    return ''


# rejected_credentials' answer for credentials holding a character outside printable ASCII (lot 191), or
# an access key / session token http.client refused in a header.
INVALID_CREDENTIAL_CHARACTER = 'invalid character'


def _resolved_credentials_invalid(session: Any, invalid_parts) -> bool:
    """True when the credentials *session* resolves (any provider) have a part *invalid_parts* names;
    False when it resolves none (or cannot: said by the STS call that follows)."""
    try:
        creds = session.get_credentials()
        frozen = creds.get_frozen_credentials()
    except Exception:  # noqa: BLE001 - none (AttributeError), or a failure the STS call that follows reports
        return False
    return bool(invalid_parts(frozen))


def _invalid_credential_character(exc) -> bool:
    from kosty.providers.aws.error_utils import invalid_credential_character
    return invalid_credential_character(exc)


def _refuse_invalid_user_agent(exc) -> None:
    """ConfigValidationError (exit 1) for a user agent http.client refused in a header: a
    configuration problem, not AWS out of reach (review of lot 188: exit 5, "retry later")."""
    from kosty.core.exceptions import ConfigValidationError
    from kosty.providers.aws.error_utils import invalid_header_value
    if invalid_header_value(exc) == 'config':
        # (botocore cleans the app id it reads from the environment / AWS profile: a user_agent_extra
        # set by code is the cause; review of lot 188)
        raise ConfigValidationError("The user agent of kosty's AWS requests holds a line break or an invalid"
                                    " character (a botocore user_agent_extra): fix that value") from exc


def credentials_problem_message(problem: str) -> str:
    """The user-facing sentence for a rejected_credentials() answer."""
    if problem == INVALID_CREDENTIAL_CHARACTER:
        # never the value itself: it is the session token, the access key (review of lot 188) or the secret
        # key (lot 191)
        return ("The AWS credentials hold a line break or an invalid character (in the access key, secret key"
                " or session token; they are printable ASCII): check their value, or the .env file they come"
                " from (Windows line ends add a carriage return, a file not saved as UTF-8 an invalid byte).")
    if ' on AssumeRole' in problem:
        return (f"The role of the AWS profile in use could not be assumed ({problem}). Check the role's"
                " trust policy and the profile's source credentials.")
    if problem in _REJECTED_KEY_CODES:
        return (f"AWS rejected the credentials ({problem}). Check the access key / secret"
                " or the profile in use.")
    return (f"The AWS credentials are expired or unusable ({problem}). For an SSO profile,"
            " run `aws sso login`; otherwise refresh the credentials in use.")


def describe_credentials_error(exc) -> tuple:
    """(kind, message) for an error raised while resolving credentials.

    kind is 'unavailable' (STS throttled / unreachable: exit 5) or 'credentials'
    (exit 3). The message carries the usual hint (expired SSO login, refused
    role) and the reason. Shared by `kosty audit` and `--profiles` (worker and
    main-thread preparation) so they say the same thing.
    """
    from kosty.core.config import _sts_unavailable
    from kosty.providers.aws.error_utils import error_code, is_credential_error, mask_secrets
    _refuse_invalid_user_agent(exc)
    if _invalid_credential_character(exc):
        return 'credentials', credentials_problem_message(INVALID_CREDENTIAL_CHARACTER)
    text = ' '.join(mask_secrets(exc).split())   # one line (a credential_process may print several)
    reason = f"{type(exc).__name__}: {text}" if text else type(exc).__name__
    if _sts_unavailable(exc):
        if local_tls_file_problem(exc):   # exit 5 still (a TLS failure), but retrying fixes nothing
            return 'unavailable', f"AWS STS could not be reached ({reason}); {CA_BUNDLE_ADVICE}."
        return 'unavailable', f"AWS STS could not be reached or is throttling ({reason}); retry later."
    if isinstance(exc, EOFError) or (isinstance(exc, RuntimeError) and 'lost sys.stdin' in str(exc)) or (
            isinstance(exc, AttributeError) and 'readline' in str(exc)):
        # botocore's MFA prompt (getpass) without a usable terminal
        return 'credentials', f"An MFA code is required but no terminal is available ({reason})."
    code = error_code(exc)
    operation = str(getattr(exc, 'operation_name', '') or '')
    # (by_origin=False: an error of botocore's credentials code that names no credentials problem, a
    # profile it cannot read, is said "could not be loaded", as in 3.13.0; exit 3 either way)
    if is_credential_error(exc, by_origin=False) or (code and operation.startswith('AssumeRole')):
        problem = f"{code} on {operation}" if operation.startswith('AssumeRole') else (code or type(exc).__name__)
        return 'credentials', f"{credentials_problem_message(problem)} (Reason: {reason})"
    return 'credentials', f"The AWS credentials could not be loaded: {reason}"


# What to do when local_tls_file_problem: AWS_CA_BUNDLE or the AWS profile's ca_bundle names the file,
# else REQUESTS_CA_BUNDLE, which botocore reads when neither is set (endpoint.py _get_verify_value).
CA_BUNDLE_ADVICE = ("check AWS_CA_BUNDLE / ca_bundle / REQUESTS_CA_BUNDLE (the CA certificate bundle file:"
                    " missing, unreadable or not PEM)")


# Items (exceptions, their texts) local_tls_file_problem reads at most: botocore's SSLError for a
# missing CA bundle needs 3 (its error, urllib3's SSLError, the FileNotFoundError).
_CHAIN_MAX = 64


def _local_file_error(error) -> bool:
    """An error of reading the CA bundle file, as urllib3 meets it in load_verify_locations: any
    built-in OSError (missing, unreadable, a directory, a link loop, a name too long, /dev/null's
    ENOTTY ...) but the network's (ConnectionError, TimeoutError), or OpenSSL's X509 / PEM error of
    a file without certificate (the handshake's own errors are library 'SSL'). Not botocore's
    SSLError itself, an OSError through its vendored requests exceptions, nor socket's errors."""
    import ssl
    if isinstance(error, ssl.SSLError):
        try:
            return getattr(error, 'library', None) in ('X509', 'PEM')
        except Exception:  # noqa: BLE001 - an attribute that raises is no answer
            return False
    return (isinstance(error, OSError) and type(error).__module__ == 'builtins'
            and not isinstance(error, (ConnectionError, TimeoutError)))


def local_tls_file_problem(exc) -> bool:
    """True for a TLS failure (botocore / urllib3 SSLError) caused by a local file, not the network:
    the CA bundle (AWS_CA_BUNDLE / ca_bundle / REQUESTS_CA_BUNDLE) missing, unreadable, a directory
    or holding no PEM certificate. urllib3 loads it (SSLContext.load_verify_locations) once the TCP
    connection is up and reports its OSError as an SSLError: "retry later" never fixes it (audit
    51). Reads no exception's text (a __str__ that raises cannot fail the message)."""
    from botocore.exceptions import SSLError
    from urllib3.exceptions import SSLError as URLLib3SSLError
    todo, seen = [(exc, False)], set()
    for _ in range(_CHAIN_MAX):   # bounded, whatever an exception chain holds
        if not todo:
            break
        error, under_ssl = todo.pop()
        if not isinstance(error, BaseException) or id(error) in seen:
            continue
        seen.add(id(error))
        if under_ssl and _local_file_error(error):
            return True
        under_ssl = under_ssl or isinstance(error, (SSLError, URLLib3SSLError))
        try:
            kwargs = getattr(error, 'kwargs', None)
            extra = list(kwargs.values()) if isinstance(kwargs, dict) else []
        except Exception:  # noqa: BLE001 - an attribute that raises is no answer
            extra = []
        nested = [error.__cause__, error.__context__, *error.args, *extra]
        todo += [(e, under_ssl) for e in nested]
    return False
