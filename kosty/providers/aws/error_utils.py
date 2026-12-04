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
from contextlib import contextmanager
from typing import Any, Iterator, List, Optional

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
})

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
})


# AWS did not answer in time or throttled after the retries (exit code 5 too).
TRANSIENT_ERROR_CODES = tuple(UNAVAILABLE_ERROR_CODES) + (
    'ReadTimeoutError', 'Throttling', 'ThrottlingException', 'RequestLimitExceeded',
    'TooManyRequestsException', 'RequestThrottled', 'SlowDown',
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


def is_credential_error(exc: BaseException) -> bool:
    """True for missing / expired credentials (exit code 3)."""
    if type(exc).__name__ in CREDENTIAL_ERROR_CODES or _error_code(exc) in CREDENTIAL_ERROR_CODES:
        return True
    text = str(exc)
    return any(code in text for code in CREDENTIAL_ERROR_CODES)


class CheckErrors(list):
    """The messages of the errors one check contained, and whether AWS
    answered one of its calls (``aws_answered``, set by record_aws_answer)."""

    aws_answered = False


class _ContainedErrors:
    """Errors contained by one check execution (one check, one region)."""

    def __init__(self, check_id: str, region: str):
        self.check_id = check_id
        self.region = region
        self.messages: CheckErrors = CheckErrors()
        # one entry per error handled (before the per-type dedup of messages):
        # the exception when AWS could not answer, None otherwise (no traceback
        # and response kept for the thousands of permission errors of a scan)
        self.handled: List[Optional[BaseException]] = []
        self._seen: set = set()

    def add(self, exc: BaseException) -> None:
        """Record exc once per (exception type, error code)."""
        self.handled.append(exc if is_unavailable_error(exc) else None)
        code = _error_code(exc)
        key = (type(exc).__name__, code)
        if key in self._seen:
            return
        self._seen.add(key)
        self.messages.append(f"{self.check_id} [{self.region}]: {type(exc).__name__}: {exc} {CONTAINED_SUFFIX}")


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


def _is_http_5xx(code: str) -> bool:
    """'502', '503' ...: the code botocore gives a 5xx whose body is no AWS error
    (the HTML page of a proxy or load balancer)."""
    return len(code) == 3 and code.isdigit() and code.startswith('5')


def is_unavailable_error(exc: BaseException) -> bool:
    """AWS could not be reached, failed (5xx), timed out or throttled after the retries (exit code 5)."""
    code = _error_code(exc)
    return type(exc).__name__ in TRANSIENT_ERROR_CODES or code in TRANSIENT_ERROR_CODES or _is_http_5xx(code)


def record_aws_answer(http_response=None, parsed=None, **kwargs) -> None:
    """botocore ``after-call`` handler: AWS answered a call of the running check.

    An answer is any HTTP response but a 5xx, a 429 or a throttling error: an empty
    listing, a "no such configuration" 404 or an AccessDenied are answers;
    "AWS could not answer" is not. Emitted in the thread that made the call,
    the one the engine ran the check in (checks start no thread of their own).
    """
    collector = _current_check.get()
    if collector is None:
        return
    error = parsed.get('Error') if isinstance(parsed, dict) else None
    code = str(error.get('Code') or '') if isinstance(error, dict) else ''
    status = getattr(http_response, 'status_code', None)
    if isinstance(status, int) and status < 500 and status != 429 and code not in TRANSIENT_ERROR_CODES:
        collector.messages.aws_answered = True


def observe_aws_answers(client: Any) -> None:
    """Have *client* report AWS's answers to the running check (record_aws_answer).

    STS is left out: the engine itself asks it for the account id, and it
    answers while every other endpoint is down. A client whose answers cannot
    be observed (not a botocore client: a test double) counts as answered, so
    the scan is never failed on what kosty could not see.
    """
    from botocore.client import BaseClient
    if not isinstance(client, BaseClient):
        collector = _current_check.get()
        if collector is not None:
            collector.messages.aws_answered = True
        return
    if client.meta.service_model.service_name == 'sts':
        return
    client.meta.events.register('after-call', record_aws_answer, unique_id='kosty-aws-answer')


def handled_errors() -> List[BaseException]:
    """The errors the running check handled so far ([] outside the engine)."""
    collector = _current_check.get()
    return list(collector.handled) if collector is not None else []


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
