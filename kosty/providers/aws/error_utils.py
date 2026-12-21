"""Permission-error handling for AWS check plugins.

Checks run read-only against AWS and routinely hit APIs the caller has no
permission for. Historically every check wrapped its body in
``except Exception: pass`` (or ``continue``), which silently turned a missing
permission into an empty result — indistinguishable from "scanned, nothing
found". That hid real coverage gaps from the user.

Convention
----------
A check NEVER crashes the scan. It still catches ``Exception`` around its AWS
calls, but instead of unconditionally swallowing, it classifies the error:

- **Permission error** (AccessDenied / UnauthorizedOperation / AuthFailure):
  the check re-raises it. Both execution paths capture it — ``ScanEngine`` routes
  it to ``ScanResult.errors`` (``core/engine.py``) and the per-service CLI path
  records it in the error list surfaced by ``cli/utils._run_checks``. The user
  then sees "N check(s) could not complete (e.g. missing permissions)" instead
  of a false "no issues found".
- **Any other error** (malformed API response, unexpected shape, transient
  glitch, a resource that vanished mid-scan): contained. The check returns the
  findings gathered so far and the scan continues, and the error is recorded
  in ``ScanResult.errors`` (see below) so the partial result is visible.

Usage in a check::

    from kosty.providers.aws.error_utils import handle_check_error

    try:
        ... AWS calls ...
    except Exception as exc:
        handle_check_error(exc)   # re-raises permission errors, else returns
        # non-permission error contained — fall through / return findings

For per-resource loops where the original code did ``continue``::

    for item in items:
        try:
            ... per-item AWS calls ...
        except Exception as exc:
            handle_check_error(exc)  # permission error surfaces; else skip item
            continue

``handle_check_error`` is the single choke point so the convention stays
uniform across all ~120 check files.

Contained errors are recorded, not hidden
-----------------------------------------
While the engine runs a check, it opens a collector (``collect_contained_errors``)
for that check and region. ``handle_check_error`` adds every contained error to
it, and the engine appends them to ``ScanResult.errors`` as
``"<check_id> [<region>]: <Type>: <message> (check continued; results may be
incomplete)"``. They never become findings. Errors that mean "this resource has
no such configuration" (codes starting with ``NoSuch`` or containing
``NotFound`` / ``Nonexistent``) are a normal answer and are not recorded. A
repeated error is recorded once per check, region and error code.
"""

import contextvars
import re
from contextlib import contextmanager
from typing import Any, Iterator, Optional

# botocore error codes that mean "the caller lacks permission", not "nothing found".
PERMISSION_ERROR_CODES = frozenset({
    "AccessDenied",
    "AccessDeniedException",
    "UnauthorizedOperation",
    "AuthFailure",
    "AuthorizationError",            # SNS
    "AuthorizationErrorException",
    "InvalidClientTokenId",          # also: region not enabled (opt-in regions)
    "UnrecognizedClientException",
})

# Codes/exception names meaning the credentials themselves are missing or
# expired: no check can succeed, so they surface like permission errors.
CREDENTIAL_ERROR_CODES = frozenset({
    "ExpiredToken",
    "ExpiredTokenException",
    "RequestExpired",
    "NoCredentialsError",
    "PartialCredentialsError",
    "CredentialRetrievalError",
    "TokenRetrievalError",
    "SignatureDoesNotMatch",         # wrong secret key, whatever the region
    "UnauthorizedSSOTokenError",     # expired SSO login (botocore, no AWS error code)
    "SSOTokenLoadError",
    "SSOError",
    "ProfileNotFound",               # AWS_PROFILE / aws_profile names a missing profile
    "RefreshWithMFAUnsupportedError",  # a ~/.aws/config MFA role whose credentials expired
    # an `aws login` session that ended or cannot be refreshed (botocore credentials.py,
    # LoginCredentialFetcher: LoginRefreshRequired, LoginInsufficientPermissions,
    # LoginTokenLoadError, LoginAuthorizationCodeError are subclasses: matched by the class
    # hierarchy, is_credential_type) (lot 182)
    "LoginError",
    "NoAuthTokenError",              # no bearer token for a token-authorized service
})


# Plain exceptions botocore's credentials module raises with a credentials meaning: no AWS code and
# no botocore type say so, only their exact (type, text) (botocore credentials.py, 1.43.1 to
# 1.44.19). RefreshableCredentials: a refresh (credential_process, container, IMDS) that hands back
# credentials already expired, mid-scan; ContainerProvider: an AWS_CONTAINER_AUTHORIZATION_TOKEN(_FILE)
# value with a line break, read again at each refresh. At startup kosty already exits 3 on them (they
# fail the credentials); mid-scan every check failed with them and the run exited 1 (lot 184).
BOTOCORE_CREDENTIAL_MESSAGES = frozenset({
    ('RuntimeError', 'Credentials were refreshed, but the refreshed credentials are still expired.'),
    ('ValueError', 'Auth token value is not a legal header value'),
})


def _botocore_credentials_failure(exc: BaseException) -> bool:
    """*exc*, of one of BOTOCORE_CREDENTIAL_MESSAGES, was raised from botocore's credentials module
    (_raised_by_botocore_credentials; the same text raised elsewhere is a programming error)."""
    if exc.__traceback__ is None:
        return True   # not raised (built by a caller): its type and text decide, as for its record
    return _raised_by_botocore_credentials(exc)


# Modules botocore's credentials code calls to read a provider's answer: dateutil parses the
# Expiration (dateutil.parser), six.raise_from re-raises its errors.
_CREDENTIAL_HELPERS = frozenset({'dateutil', 'six'})


def _innermost_frame(exc: BaseException):
    """(module, function) of the innermost frame of *exc*'s traceback outside _CREDENTIAL_HELPERS,
    or None."""
    frames = []
    tb = exc.__traceback__
    while tb is not None:
        frames.append((str(tb.tb_frame.f_globals.get('__name__') or ''), tb.tb_frame.f_code.co_name))
        tb = tb.tb_next
    for module, function in reversed(frames):
        if module.split('.', 1)[0] not in _CREDENTIAL_HELPERS:
            return module, function
    return None


def _refresh_answer_failure(exc: BaseException) -> bool:
    """*exc* was raised while botocore stored a refresh's answer: the innermost frame outside dateutil /
    six is RefreshableCredentials._set_from_data (botocore 1.43.1 to 1.44.19), which parses the
    Expiration a credential_process / container / IMDS refresh returned. _protected_refresh calls it
    outside its try: an unparsable or impossible Expiration ("garbage", month 13: ParserError, or a
    TypeError for a value that is no text) failed every later call, every check recorded it, exit 1,
    where the same failure at startup exits 3 (lot 188). Narrowed to that frame (review of lot 188):
    a programming error elsewhere in botocore.credentials (create_from_metadata without a key, a
    refresh function of the wrong arity, a provider built without its config) is no credentials
    error, nor the same types raised by kosty, a plugin or another botocore module."""
    return _innermost_frame(exc) == ('botocore.credentials', '_set_from_data')


def _raised_by_botocore_credentials(exc: BaseException) -> bool:
    """*exc* was raised by botocore's credentials code: the innermost frame of its traceback outside
    dateutil / six is in botocore.credentials. Decides whose the two exact texts of
    BOTOCORE_CREDENTIAL_MESSAGES are (a stale refresh, a container token with a line break); any
    other error of that module is judged by _refresh_answer_failure."""
    frame = _innermost_frame(exc)
    return frame is not None and frame[0] == 'botocore.credentials'


def is_credential_type(cls) -> bool:
    """True when the exception class or one of its bases is a credentials error by name
    (UnauthorizedSSOTokenError is an SSOError, LoginRefreshRequired a LoginError)."""
    return any(base.__name__ in CREDENTIAL_ERROR_CODES for base in getattr(cls, '__mro__', ()))

# The service could not be reached or is failing (exit code 5).
UNAVAILABLE_ERROR_CODES = frozenset({
    "EndpointConnectionError",
    "ProxyConnectionError",          # the HTTPS proxy is down
    "ConnectTimeoutError",
    "ConnectionClosedError",
    "ServiceUnavailable",
    "ServiceUnavailableException",
    "InternalFailure",
    "InternalError",
    "SSLError",                      # TLS handshake failed (an inspecting proxy, a certificate mismatch)
    # botocore's wrapper of any other exception of the HTTP client while sending (httpsession:
    # "An HTTP Client raised an unhandled exception"): no request reached AWS, as for the
    # transport errors above. A run every check of which failed with it exited 0 (lot 188);
    # the proxy URLs urllib3 cannot parse that raised it are refused before the scan (exit 1).
    "HTTPClientError",
})


# AWS did not answer in time or throttled after the retries (exit code 5 too).
TRANSIENT_ERROR_CODES = tuple(UNAVAILABLE_ERROR_CODES) + (
    'ReadTimeoutError',
    # a body botocore cannot parse: a proxy's HTML page that is not well-formed XML
    # (Squid's <!DOCTYPE ...><meta ...>), an empty 407, for query / EC2-protocol services
    'ResponseParserError',
    'Throttling', 'ThrottlingException', 'RequestLimitExceeded',
    'TooManyRequestsException', 'RequestThrottled', 'SlowDown',
    # the other throttling codes botocore retries (retries/standard.py, data/_retry.json)
    'ThrottledException', 'RequestThrottledException', 'ProvisionedThroughputExceededException',
    'PriorRequestNotComplete', 'EC2ThrottledException', 'BandwidthLimitExceeded', 'TransactionInProgressException',
)


# Ends the message of an error a check contained (it went on with the others).
CONTAINED_SUFFIX = "(check continued; results may be incomplete)"


def is_permission_error(exc: BaseException) -> bool:
    """Return True if an exception represents an AWS permission denial.

    Recognizes botocore ``ClientError`` by its ``Error.Code`` and falls back to
    a substring match on the string form so wrapped or re-raised errors are
    still caught.

    Args:
        exc: The caught exception.

    Returns:
        True when the error is an AccessDenied/UnauthorizedOperation/AuthFailure.
    """
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        code = response.get("Error", {}).get("Code")
        if code in PERMISSION_ERROR_CODES or code in CREDENTIAL_ERROR_CODES:
            return True
    if type(exc).__name__ in CREDENTIAL_ERROR_CODES:
        return True
    text = str(exc)
    return any(code in text for code in PERMISSION_ERROR_CODES | CREDENTIAL_ERROR_CODES)


def handle_check_error(exc: Exception) -> None:
    """Apply the shared check error convention: record the error, keep scanning.

    Under the engine (a collector is active), a permission error is recorded
    and the caller goes on with the next resource: one bucket whose policy
    denies the scanner must not discard what the check found on the others.
    The recorded AccessDenied still sets exit code 4 (exit_codes counts
    permission errors wherever they appear).

    Re-raised as before:
    - credential errors (expired token, no credentials): every later call
      would fail too, so the check stops (exit code 3);
    - a permission error outside the engine (check called directly), so the
      caller sees it.

    Any other error is contained (recorded) and the caller swallows it
    (``pass``/``continue``).

    Args:
        exc: The exception caught inside a check.

    Raises:
        Exception: the original ``exc`` in the cases above.
    """
    if is_credential_error(exc):
        raise exc
    if is_permission_error(exc):
        collector = _current_check.get()
        if collector is None:
            raise exc
        collector.add(exc)
        return
    _record_contained_error(exc)


def is_credential_error(exc: BaseException, by_origin: bool = True) -> bool:
    """True for missing / expired credentials (exit code 3).

    The error code or the exception type decide; the text only for an error that has
    neither, a message wrapping another error ("organization: access validation failed:
    ExpiredToken ..."). Never for kosty's configuration errors and AWSUnavailableError (exit
    5), nor from the text of botocore's own errors or of an AWS answer with another code:
    they quote the user's values and names (AWS_RETRY_MODE=ExpiredToken, a profile or source
    profile named ExpiredToken, an endpoint URL, an SCP named ExpiredTokenGuard, a tag value
    ExpiredTokenCleanup). `audit --profiles` made such a configuration error a credentials
    failure (exit 3, the single run 1), and handle_check_error stopped the check on such an
    AWS answer as on expired credentials.
    """
    from botocore.exceptions import BotoCoreError, WaiterError
    from kosty.core.exceptions import AWSUnavailableError, ConfigNotFoundError, ConfigValidationError
    if isinstance(exc, (ConfigValidationError, ConfigNotFoundError, AWSUnavailableError)):
        return False
    if (type(exc).__name__, str(exc)) in BOTOCORE_CREDENTIAL_MESSAGES:
        return _botocore_credentials_failure(exc)   # botocore's own text: by its origin (lot 184)
    if invalid_credential_character(exc):
        return True   # a line break in the access key / session token (review of lot 188), an invalid character (lot 191)
    if by_origin and _refresh_answer_failure(exc):
        # whatever its type and text (lot 188); not *by_origin*: the startup message keeps saying
        # "could not be loaded" for a configuration botocore cannot read (InvalidConfigError ...)
        return True
    if is_credential_type(type(exc)) or _error_code(exc) in CREDENTIAL_ERROR_CODES:
        return True
    if isinstance(exc, WaiterError):
        # the AWS answer that stopped the waiter: its code, as the exit code reads it (lot 182)
        return _waiter_code(exc) in CREDENTIAL_ERROR_CODES
    if isinstance(exc, BotoCoreError) or _error_code(exc):
        return False
    # Another type: read as the exit code reads its record ("<Type>: <message>", lot 182): a
    # KeyError naming ExpiredTokenRotator is none; kosty's RuntimeError wrapping an aborted
    # organization scan, by what it wraps (an AWS answer by its code, a botocore error by its
    # type, else its text).
    from kosty.core.exit_codes import _credentials
    return _credentials(f"{type(exc).__name__}: {exc}")


class CheckErrors(list):
    """The messages of the errors one check contained, whether AWS answered one
    of its calls (``aws_answered``, set by record_aws_answer) and whether it called
    AWS at all (``aws_called``, set by record_aws_call)."""

    aws_answered = False
    aws_called = False


class _ContainedErrors:
    """Errors contained by one check execution (one check, one region)."""

    def __init__(self, check_id: str, region: str):
        self.check_id = check_id
        self.region = region
        self.messages: CheckErrors = CheckErrors()
        self._seen: set = set()   # (type, code) keys only: no exception is kept

    def add(self, exc: BaseException) -> None:
        """Record exc once per (exception type, error code)."""
        code = _error_code(exc)
        key = (type(exc).__name__, code)
        if key in self._seen:
            return
        self._seen.add(key)
        self.messages.append(f"{self.check_id} [{self.region}]: {describe_error(exc)} {CONTAINED_SUFFIX}")


_current_check: contextvars.ContextVar[Optional[_ContainedErrors]] = contextvars.ContextVar(
    'kosty_contained_errors', default=None)


@contextmanager
def collect_contained_errors(check_id: str, region: str) -> Iterator[_ContainedErrors]:
    """Collect the errors handle_check_error contains while a check runs.

    The engine wraps each check execution with this. Outside it (a check
    called directly), contained errors are swallowed as before.
    """
    collector = _ContainedErrors(check_id, region)
    token = _current_check.set(collector)
    try:
        yield collector
    finally:
        _current_check.reset(token)


def _waiter_code(exc: BaseException) -> str:
    """The error code of the AWS answer a botocore WaiterError recorded, or ''."""
    response = getattr(exc, "last_response", None)
    error = response.get("Error") if isinstance(response, dict) else None
    return str(error.get("Code") or '') if isinstance(error, dict) else ''


def _error_code(exc: BaseException) -> str:
    """Return the botocore error code of exc, or '' when it has none."""
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        return str(response.get("Error", {}).get("Code") or '')
    return ''


def is_absent_resource_error(exc: BaseException) -> bool:
    """Return True when exc means "no such configuration/resource", a normal answer.

    Examples: NoSuchBucketPolicy, NoSuchPublicAccessBlockConfiguration,
    ServerSideEncryptionConfigurationNotFoundError, ResourceNotFoundException,
    WAFNonexistentItemException.
    """
    code = _error_code(exc) or type(exc).__name__
    return code.startswith('NoSuch') or 'NotFound' in code or 'Nonexistent' in code


def _record_contained_error(exc: BaseException) -> None:
    """Add exc to the running check's collector unless it is an absent-resource answer."""
    collector = _current_check.get()
    if collector is None or is_absent_resource_error(exc):
        return
    collector.add(exc)


def error_code(exc: BaseException) -> str:
    """Public alias: the AWS error code of a botocore ClientError ('' otherwise)."""
    return _error_code(exc)


def _is_http_unavailable(code: str) -> bool:
    """'502', '503' ..., '429': the code botocore gives a 5xx / 429 whose body is no
    AWS error (the HTML page of a proxy or load balancer)."""
    return len(code) == 3 and code.isdigit() and (code.startswith('5') or code == '429')


# Ends the message of an HTTP answer that says AWS could not answer when its error
# code does not: " (HTTP 500)" for a 5xx / 429 with a service-specific code
# (InternalServerException, ServiceException ...), NOT_AN_AWS_ANSWER for a page
# without AWS request id or error code (a proxy's 403 / 407 HTML page).
NOT_AN_AWS_ANSWER = "not an AWS answer"


def _could_not_answer(status, code: str, request_id) -> bool:
    """An HTTP answer that is no answer from AWS: a 5xx, a 429, a throttling code,
    or an error without AWS request id and AWS error code (an HTML page of a proxy:
    botocore's code is then empty or the HTTP status; every AWS answer has a request id)."""
    if code in TRANSIENT_ERROR_CODES or status >= 500 or status == 429:
        return True
    return status >= 300 and not request_id and (not code or code.isdigit())


def _http_answer(exc: BaseException):
    """(status, code, request id) of the HTTP answer behind *exc*, None without one."""
    response = getattr(exc, "response", None)
    metadata = response.get("ResponseMetadata") if isinstance(response, dict) else None
    status = metadata.get("HTTPStatusCode") if isinstance(metadata, dict) else None
    if not isinstance(status, int):
        return None
    return status, _error_code(exc), metadata.get("RequestId")


def unanswered_note(exc: BaseException) -> str:
    """' (HTTP 500)' / ' (HTTP 403, not an AWS answer)' when the HTTP answer behind
    *exc* means AWS could not answer but its error code does not say so ('' otherwise),
    so that its recorded message says it (exit_codes.is_unreachable_error)."""
    answer = _http_answer(exc)
    if answer is None:
        return ""
    status, code, request_id = answer
    if code in TRANSIENT_ERROR_CODES or _is_http_unavailable(code):
        return ""   # the message already names it: "(Throttling)", "(503)"
    if status >= 500 or status == 429:
        return f" (HTTP {status})"
    if _could_not_answer(status, code, request_id):
        return f" (HTTP {status}, {NOT_AN_AWS_ANSWER})"
    return ""


# "scheme://<user info>@": the authority's user info, up to its last '@' (a password may hold an
# unencoded '@'), never past a '/', '?' or '#' (an '@' of a path or query is no user info: review of
# lot 188); a password with an unencoded '/' is masked by the proxy pieces below.
_URL_USER_INFO = re.compile(r"(?i)\b([a-z][a-z0-9+.\-]*://)[^\s'\"<>/?#]*@")
# A meaningful piece of a proxy's user info: longer than "a:b".
_MIN_SECRET_PIECE = 4


def _proxy_values() -> list:
    """The values of the proxy variables botocore reads that hold user info (HTTP(S)_PROXY, as urllib
    picks them)."""
    import os
    from urllib.request import getproxies_environment
    if not any(name.lower() in ('http_proxy', 'https_proxy') for name in os.environ):
        return []
    return [str(value) for scheme, value in getproxies_environment().items()
            if scheme in ('http', 'https') and '@' in str(value)]


def _proxy_user_info_pieces(values) -> list:
    """The user info of the proxy *values*, as written and percent-decoded (a leading "//" or
    "scheme://" left out, as botocore reads it), whole and up to its first '/', '?' or '#' (urllib3
    quotes that part as the authority: 'alice:S3' of http://alice:S3/cr3t@host), that part split at
    its last '@' too (urllib3's user and host), longest first. Not what follows a '/', '?' or '#'
    (urllib3 never quotes it alone, and a piece such as `Token` would mask the code of
    `(ExpiredToken)` the exit code reads: review of lot 188)."""
    from urllib.parse import unquote
    pieces = set()
    for value in values:
        info = value.split('://', 1)[1] if '://' in value else value[2:] if value.startswith('//') else value
        info = info.rsplit('@', 1)[0]
        for form in (info, unquote(info)):
            authority = re.split(r'[/?#]', form)[0]
            pieces.update(p for p in (form, authority, *authority.rsplit('@', 1)) if len(p) >= _MIN_SECRET_PIECE)
    return sorted(pieces, key=len, reverse=True)


# http.client's "Invalid header value b'...'" (putheader), wrapped by botocore's HTTPClientError: the
# value is a session token, an Authorization header (the access key) or the user agent; never shown
# (review of lot 188: a token with a line break was printed in full).
_HEADER_VALUE = re.compile(r"""(Invalid header value )b?(?:'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")""")
# The user agent botocore sends (boto3 sessions: "Boto3/<version> ..."); kosty sets no part of it.
_USER_AGENT_PREFIXES = ('Boto3/', 'Botocore/', 'botocore/', 'aws-cli/', 'aws-sdk-')


# Characters AWS credentials are made of: printable ASCII (access key ids are `[\w]+`, IAM API Reference,
# AccessKey; secret keys and session tokens are base64 text). Anything else (a lone surrogate, the byte
# 0xE9 of a Latin-1 .env file as Python reads the environment; an accented letter; a control character)
# cannot be signed: botocore's SigV4 signer raised AttributeError ("'Header' object has no attribute
# 'split'") or UnicodeEncodeError, or the request left with it (lot 191).
_NOT_PRINTABLE_ASCII = re.compile(r'[^\x20-\x7e]')
# (attribute of botocore's frozen credentials, its name in messages)
_CREDENTIAL_PARTS = (('access_key', 'access key'), ('secret_key', 'secret key'), ('token', 'session token'))


class InvalidCredentialCharacterError(Exception):
    """The credentials a request would be signed with hold a character outside printable ASCII
    (refuse_invalid_credentials): a credentials error (exit 3) whose text names the parts, never
    their values."""


def invalid_credential_parts(frozen: Any) -> list:
    """The names of the parts of botocore's *frozen* credentials (access_key, secret_key, token) that
    hold a character outside printable ASCII, in that order; [] when none does."""
    return [name for attribute, name in _CREDENTIAL_PARTS
            if isinstance(getattr(frozen, attribute, None), str)
            and _NOT_PRINTABLE_ASCII.search(getattr(frozen, attribute))]


def invalid_credentials_error(parts: list) -> InvalidCredentialCharacterError:
    """The error for the credential *parts* invalid_credential_parts named."""
    verb = 'holds' if len(parts) == 1 else 'hold'
    return InvalidCredentialCharacterError(f"the {' and '.join(parts)} of the AWS credentials {verb} a character"
                                           " outside printable ASCII (the request was not sent)")


def refuse_invalid_credentials(request=None, request_signer=None, signature_version=None, **kwargs) -> None:
    """botocore ``before-sign`` handler: InvalidCredentialCharacterError when the credentials the
    request would be signed with hold a character outside printable ASCII (invalid_credential_parts).
    The credentials are read as RequestSigner.get_auth_instance reads them next (botocore 1.43.1 to
    1.44.19: the request's own credentials, else the signer's), so a mid-scan refresh is judged too;
    an unsigned or token-signed request uses none."""
    import botocore.auth
    signer = botocore.auth.AUTH_TYPE_MAPS.get(signature_version)   # none for botocore.UNSIGNED
    if signer is None or getattr(signer, 'REQUIRES_TOKEN', False) or getattr(signer, 'REQUIRES_IDENTITY_CACHE', False):
        return   # unsigned, bearer token, S3 Express session credentials (issued by AWS): not these credentials
    context = getattr(request, 'context', None)
    signing = context.get('signing', {}) if isinstance(context, dict) else {}
    credentials = signing.get('request_credentials') or getattr(request_signer, '_credentials', None)
    # (none: nothing is signed with credentials; a frozen set has no get_frozen_credentials)
    frozen = credentials.get_frozen_credentials() if hasattr(credentials, 'get_frozen_credentials') else credentials
    parts = invalid_credential_parts(frozen)
    if parts:
        raise invalid_credentials_error(parts)


def invalid_credential_character(exc: BaseException) -> bool:
    """*exc* means the credentials hold a line break or a character that cannot be sent: kosty refused
    them before signing (InvalidCredentialCharacterError), or http.client refused the access key /
    session token in a header (invalid_header_value; a client without kosty's handlers)."""
    return isinstance(exc, InvalidCredentialCharacterError) or invalid_header_value(exc) == 'credentials'


def invalid_header_value(exc: BaseException) -> str:
    """'credentials' / 'config' for an HTTPClientError of http.client's "Invalid header value" (a CR
    or LF, or a character outside latin-1, in a header), else ''. The request never left: no
    transport failure (exit 5). Read from the value's start: the user agent is configuration (its
    extra / app id parts), anything else kosty's read-only calls send is a credential, the session
    token (X-Amz-Security-Token) or the access key (Authorization) — a CRLF .env file (review of lot
    188: "AWS STS could not be reached ... retry later", exit 5, the token printed)."""
    if type(exc).__name__ != 'HTTPClientError':
        return ''
    match = _HEADER_VALUE.search(str(exc))
    if match is None:
        return ''
    value = match.group(0)[len(match.group(1)):].lstrip('b')[1:]
    return 'config' if value.startswith(_USER_AGENT_PREFIXES) else 'credentials'


def mask_secrets(text: str) -> str:
    """*text* with the user info of every URL (scheme://user:password@host -> scheme://***@host)
    and of the proxy variables in use masked: a proxy URL urllib3 cannot parse made every check
    fail with an error quoting its user name and password, recorded in the JSON report's errors
    and printed by --debug (lot 188). Applied to every recorded error (describe_error)."""
    text = _URL_USER_INFO.sub(r'\1***@', str(text))
    text = _HEADER_VALUE.sub(r'\1***', text)
    values = _proxy_values()
    for value in values:
        # the proxy URL as botocore quotes it (ProxyConnectionError: its own mask_proxy_url leaves
        # what follows a '?' or '#' of the password, spaces and quotes included): everything from
        # its "//" to its host, at most the value's length
        host = value.rsplit('@', 1)[1]
        if host:
            text = re.sub(r"(?:[A-Za-z][A-Za-z0-9+.\-]*:)?//[^\n]{0,%d}?@%s" % (len(value), re.escape(host)),
                          lambda _match: '***@' + host, text)
    for piece in _proxy_user_info_pieces(values):
        text = text.replace(piece, '***')
    return text


def describe_error(exc: BaseException) -> str:
    """'<Type>: <message>' of a recorded error, with its unanswered_note, URL / proxy user info
    masked (mask_secrets). A botocore credentials text (BOTOCORE_CREDENTIAL_MESSAGES) raised by
    other code says so: is_credential_error judges it by its origin, and the exit code reads its
    record as the same decision (lot 188: exit 3 for an error the check had contained). Any other
    error botocore's credentials code raised (_raised_by_botocore_credentials) whose record would
    not read as credentials says so too (BOTOCORE_CREDENTIALS_FAILURE): exit 3, as
    is_credential_error decides (lot 188)."""
    from kosty.core.exit_codes import _credentials
    text = f"{type(exc).__name__}: {mask_secrets(exc)}{unanswered_note(exc)}"
    if (type(exc).__name__, str(exc)) in BOTOCORE_CREDENTIAL_MESSAGES:
        if not _botocore_credentials_failure(exc):
            text += f" {NOT_BOTOCORE_CREDENTIALS}"
    elif _refresh_answer_failure(exc) and not _credentials(text):
        text += f" {BOTOCORE_CREDENTIALS_FAILURE}"
    elif invalid_credential_character(exc):
        text += f" {INVALID_CREDENTIAL_CHARACTER}"
    elif invalid_header_value(exc) == 'config':
        text += f" {INVALID_HEADER_CONFIGURATION}"
    return text


# Ends the record of a botocore credentials text another module raised (describe_error).
NOT_BOTOCORE_CREDENTIALS = "(not raised by botocore's credentials)"
# Ends the record of another error botocore's credentials code raised (describe_error): exit 3.
BOTOCORE_CREDENTIALS_FAILURE = "(a failure of botocore's credentials)"
# Ends the record of credentials refused before signing (lot 191), or of an access key / session token
# http.client refused in a header: exit 3.
INVALID_CREDENTIAL_CHARACTER = ("(a line break or invalid character in the access key, secret key or session token:"
                                " check its value, or the .env file it comes from)")
# Ends the record of a user agent http.client refused in a header: a configuration error (not 5).
INVALID_HEADER_CONFIGURATION = "(a line break or invalid character in the user agent: a configuration error)"


def is_unavailable_error(exc: BaseException) -> bool:
    """AWS could not be reached, failed (5xx), timed out or throttled after the
    retries, or a proxy answered in its place (exit code 5)."""
    if invalid_header_value(exc):
        return False   # a header value http.client refused: the request was never sent
    code = _error_code(exc)
    if type(exc).__name__ in TRANSIENT_ERROR_CODES or code in TRANSIENT_ERROR_CODES or _is_http_unavailable(code):
        return True
    answer = _http_answer(exc)
    return answer is not None and _could_not_answer(*answer)


def record_aws_answer(http_response=None, parsed=None, **kwargs) -> None:
    """botocore ``after-call`` handler: AWS answered a call of the running check.

    An answer is any HTTP response from AWS but a 5xx (whatever its error code), a
    429 or a throttling error: an empty listing, a "no such configuration" 404 or an
    AccessDenied are answers; "AWS could not answer" is not, nor an error page
    without AWS request id and error code (a proxy's 403 / 407 page). Emitted in the
    thread that made the call, the one the engine ran the check in (checks start
    no thread of their own).
    """
    collector = _current_check.get()
    if collector is None:
        return
    error = parsed.get('Error') if isinstance(parsed, dict) else None
    code = str(error.get('Code') or '') if isinstance(error, dict) else ''
    metadata = parsed.get('ResponseMetadata') if isinstance(parsed, dict) else None
    request_id = metadata.get('RequestId') if isinstance(metadata, dict) else None
    status = getattr(http_response, 'status_code', None)
    if isinstance(status, int) and not _could_not_answer(status, code, request_id):
        collector.messages.aws_answered = True


def record_aws_call(**kwargs) -> None:
    """botocore ``before-call`` handler: the running check called AWS (answered or not)."""
    collector = _current_check.get()
    if collector is not None:
        collector.messages.aws_called = True


_HTML_TYPES = ('text/html', 'application/xhtml')
_BODY_REQUEST_ID = re.compile(rb'<requestid\s*>', re.IGNORECASE)


def refuse_html_page(response_dict=None, **kwargs) -> None:
    """botocore ``before-parse`` handler: a 2xx HTML page is no AWS answer.

    The block or "caution" page of a TLS-inspecting proxy (Zscaler, Netskope ...)
    answered with HTTP 200 was parsed as an empty answer by the JSON parsers, and by
    the XML parsers when well-formed: "no issues found", exit 0, nothing scanned. It
    now fails as an unparsable body (ResponseParserError: AWS could not answer, exit 5
    when AWS answered nothing else).

    Only a page without AWS request id is refused: no AWS API kosty calls answers
    text/html, and every AWS answer carries its request id where botocore reads it
    (the x-amzn-RequestId header of the JSON, REST and CBOR protocols, S3's
    x-amz-request-id, the <RequestId> / <requestId> element of the query and EC2
    protocols); a streaming body is not read.
    """
    if not isinstance(response_dict, dict):
        return
    status = response_dict.get('status_code')
    if not isinstance(status, int) or status >= 300:
        return
    try:
        headers = {str(name).lower(): value for name, value in (response_dict.get('headers') or {}).items()}
    except Exception:
        return
    if not str(headers.get('content-type') or '').strip().lower().startswith(_HTML_TYPES):
        return
    if headers.get('x-amzn-requestid') or headers.get('x-amz-request-id'):
        return
    body = response_dict.get('body')
    if isinstance(body, (bytes, bytearray)) and _BODY_REQUEST_ID.search(body):
        return
    from botocore.parsers import ResponseParserError
    raise ResponseParserError(f"an HTML page (HTTP {status}) instead of an AWS answer: "
                              "a proxy answered in place of AWS")


def refuse_html_pages(client: Any) -> Any:
    """Register refuse_html_page on a botocore *client* (any other object is left
    as is) and return it: STS too, whose 200 page was read as an empty answer and
    failed every check with KeyError 'GetCallerIdentityResult' (exit 1). Registers
    refuse_invalid_credentials too (lot 191)."""
    from botocore.client import BaseClient
    if isinstance(client, BaseClient):
        client.meta.events.register('before-parse', refuse_html_page, unique_id='kosty-html-page')
        client.meta.events.register('before-sign', refuse_invalid_credentials, unique_id='kosty-credentials')
    return client


def session_refuses_html_pages(session: Any) -> Any:
    """Register refuse_html_page on a boto3 *session* (any other object is left as is)
    and return it: every client it creates afterwards inherits it, botocore's own too
    (the STS / SSO clients resolving a ~/.aws/config role or an SSO profile, whose
    200 page failed with KeyError 'AssumeRoleResult' / 'roleCredentials', exit 3).
    Registers refuse_invalid_credentials too: every request of every kosty session,
    the AssumeRole of role_arn and botocore's own included, is refused before signing
    when its credentials hold an invalid character (lot 191)."""
    from boto3.session import Session   # the class itself: boto3.Session may be a test double
    if isinstance(session, Session):
        session.events.register('before-parse', refuse_html_page, unique_id='kosty-html-page')
        session.events.register('before-sign', refuse_invalid_credentials, unique_id='kosty-credentials')
    return session


def observe_aws_answers(client: Any) -> None:
    """Have *client* report its calls and AWS's answers to the running check
    (record_aws_call, record_aws_answer), and refuse a proxy's HTML page as an
    answer (refuse_html_page).

    STS is left out of the answers: the engine itself asks it for the account
    id, and it answers while every other endpoint is down (its HTML pages are
    refused all the same). A client whose answers cannot
    be observed (not a botocore client: a test double) counts as answered, so
    the scan is never failed on what kosty could not see.
    """
    from botocore.client import BaseClient
    if not isinstance(client, BaseClient):
        collector = _current_check.get()
        if collector is not None:
            collector.messages.aws_answered = True
        return
    refuse_html_pages(client)
    if client.meta.service_model.service_name == 'sts':
        return
    client.meta.events.register('before-call', record_aws_call, unique_id='kosty-aws-call')
    client.meta.events.register('after-call', record_aws_answer, unique_id='kosty-aws-answer')


def record_check_error(exc: BaseException) -> bool:
    """Record *exc* on the running check without raising, even a permission error.

    For checks made of independent sections (public exposure): one denied
    section must not discard what the other sections found. Returns False when
    no engine collector is active (check called directly), so the caller can
    still raise.
    """
    collector = _current_check.get()
    if collector is None:
        return False
    if not is_absent_resource_error(exc):
        collector.add(exc)
    return True
