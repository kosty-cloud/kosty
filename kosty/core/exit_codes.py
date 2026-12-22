"""Process exit codes, as documented in docs/CLI_REFERENCE.md ("Exit Codes").

0  success (findings do not change the exit code)
1  general error: invalid configuration, a report that could not be saved,
   a failed profile in `audit --profiles`
2  invalid arguments (raised by click itself)
3  AWS credentials error: no / expired credentials
4  permission denied: at least one check was refused by IAM
5  service unavailable: an AWS endpoint could not be reached
6  findings threshold met: --fail-on <severity> was given and the scan, which
   otherwise succeeded, found at least one finding at or above that severity

When several apply, the most fundamental wins: 3 > 4 > 5. Code 6 is opt-in
(only with --fail-on) and applies only to an otherwise-successful scan (0):
a real error — 1/3/4/5 — always takes precedence, since the scan is incomplete.
"""

import re
from typing import Iterable

from kosty.providers.aws.error_utils import (
    BOTOCORE_CREDENTIAL_MESSAGES, BOTOCORE_CREDENTIALS_FAILURE, CONTAINED_SUFFIX, INVALID_CREDENTIAL_CHARACTER,
    INVALID_HEADER_CONFIGURATION, CREDENTIAL_ERROR_CODES, NOT_AN_AWS_ANSWER, PERMISSION_ERROR_CODES,
    TRANSIENT_ERROR_CODES, UNAVAILABLE_ERROR_CODES,
)

SUCCESS = 0
GENERAL_ERROR = 1
INVALID_ARGUMENTS = 2
CREDENTIALS_ERROR = 3
PERMISSION_DENIED = 4
SERVICE_UNAVAILABLE = 5
FINDINGS_THRESHOLD = 6


def _mentions(message: str, codes) -> bool:
    return any(code in message for code in codes)


# botocore's ClientError text: "An error occurred (<Code>) when calling the <Op> operation
# [(reached max retries: N)]: <the AWS message>"
_AWS_ANSWER = re.compile(r'An error occurred \(([^)]*)\) when calling the \S+ operation')


# "<prefix>: <Type>: <message>": the exception type describe_error recorded ("aws-ec2-001
# [us-east-1]: ConnectionClosedError: ...", "123456789012: account not scanned: ClientError: ...").
_RECORDED_TYPE = re.compile(r'(?:^|: )([A-Z][A-Za-z0-9_]*): ')
# kosty's RuntimeError wraps another error's text (an aborted organization scan of an `audit
# --profiles` profile, "organization: access validation failed: <Type>: ..."): what it wraps decides.
_WRAPPERS = frozenset({'RuntimeError'})
# the code of an answer: "An error occurred (<Code>)" (a WaiterError's "Waiter <name> failed: An
# error occurred (<Code>): <message>", a ClientError's whose operation was cut off)
_WAITER_ANSWER = re.compile(r'An error occurred \(([^)]*)\)')


def _botocore_class(name: str):
    """The botocore exception class (BotoCoreError, not ClientError) named *name*, or None."""
    import botocore.exceptions
    cls = getattr(botocore.exceptions, name, None)
    return cls if isinstance(cls, type) and issubclass(cls, botocore.exceptions.BotoCoreError) else None


def _recorded_error(message: str):
    """(type name, botocore class or None, text after the type) of the error *message* records,
    kosty's wrappers skipped; (None, None, the text left) when it records no type before its
    first AWS answer (an answer's message may quote other names)."""
    while True:
        recorded = _RECORDED_TYPE.search(message)
        answer = _AWS_ANSWER.search(message)
        if recorded is None or (answer is not None and answer.start() < recorded.start()):
            return None, None, message
        name, rest = recorded.group(1), message[recorded.end():]
        if name not in _WRAPPERS or _botocore_credentials_text(name, rest):
            return name, _botocore_class(name), rest
        message = rest


# Ends of the records error_utils.describe_error marks as credentials errors.
_CREDENTIAL_MARKERS = (BOTOCORE_CREDENTIALS_FAILURE, INVALID_CREDENTIAL_CHARACTER)


def _record_end(message: str) -> str:
    """*message* without the suffix a contained error ends with."""
    return message[:-len(CONTAINED_SUFFIX)].rstrip() if message.endswith(CONTAINED_SUFFIX) else message


def _local_failure(message: str) -> bool:
    """A record error_utils.describe_error marked as a header value http.client refused before
    sending (the user agent): a configuration error, never "AWS could not be reached" (lot 188)."""
    return _record_end(str(message)).endswith(INVALID_HEADER_CONFIGURATION)


def _botocore_credentials_text(name: str, rest: str) -> bool:
    """A recorded plain exception botocore raises with a credentials meaning (a RuntimeError
    "Credentials were refreshed, but the refreshed credentials are still expired." ...), by its
    exact type and whole text (error_utils.BOTOCORE_CREDENTIAL_MESSAGES; lot 184)."""
    text = rest[:-len(CONTAINED_SUFFIX)].rstrip() if rest.endswith(CONTAINED_SUFFIX) else rest
    return (name, text) in BOTOCORE_CREDENTIAL_MESSAGES


def _credentials(message: str) -> bool:
    """A recorded error meaning the credentials failed (exit 3).

    - a botocore error (BotoCoreError: NoCredentialsError, LoginRefreshRequired, SSOTokenLoadError,
      ConnectionClosedError ...) by its type and its bases only (lot 182): its text carries the
      request URL, profile names, values (a ConnectionClosedError on a Lambda function named
      ExpiredTokenRotator exited 3); a WaiterError by the code of the answer it records;
    - an AWS answer ("An error occurred (<Code>) when calling the <Op> operation") by its error
      code, never by its message, which quotes the user's names (an SCP named ExpiredTokenGuard in
      an UnauthorizedOperation, a tag value ExpiredTokenCleanup in an InvalidParameterValue: 3
      where 4 and 0 were right); only the first answer counts: a recorded error holds one
      exception, and an "An error occurred (...)" after it is its message quoting another (an
      AccessDenied quoting an ExpiredToken answer exited 3 where is_credential_error judges it by
      its own code: lot 182); the text before it (an organization or account prefix) counts;
    - kosty's AuthenticationError (the session could not be built) is one;
    - a plain RuntimeError / ValueError of botocore's credentials module (credentials refreshed but
      still expired, an invalid container authorization token) by its exact type and whole text
      (lot 184): the RuntimeError was read as one of kosty's wrappers, exit 1;
    - another recorded type (KeyError, ValueError ...: a programming error quoting a name)
      by its name only;
    - a message recording no type (a bare "organization: access validation failed: ExpiredToken")
      by its text;
    - any record error_utils.describe_error marked as a credentials error is_credential_error
      decided by origin or content (an unparsable Expiration of a refresh: ParserError; a line
      break in the access key or session token, which http.client refused in a header: lot 188).
    """
    from kosty.providers.aws.error_utils import is_credential_type
    if _record_end(message).endswith(_CREDENTIAL_MARKERS):
        return True
    name, cls, rest = _recorded_error(message)
    if name is not None and _botocore_credentials_text(name, rest):
        return True
    if cls is not None:
        if cls.__name__ == 'WaiterError':
            answer = _WAITER_ANSWER.search(rest)
            return bool(answer) and answer.group(1) in CREDENTIAL_ERROR_CODES
        return is_credential_type(cls)
    if name is not None:
        # a ClientError (or a modeled exception) records its answer right after its type,
        # "An error occurred (<Code>)" (its operation may be cut off: the code still decides)
        answer = _WAITER_ANSWER.match(rest)
        if answer is None:
            return name == 'AuthenticationError' or name in CREDENTIAL_ERROR_CODES
        before = message[:len(message) - len(rest)]
    else:
        answer = _AWS_ANSWER.search(rest)
        if answer is None:
            return _mentions(message, CREDENTIAL_ERROR_CODES)
        before = message[:len(message) - len(rest) + answer.start()]
    return answer.group(1) in CREDENTIAL_ERROR_CODES or _mentions(before, CREDENTIAL_ERROR_CODES)


def _permission(message: str) -> bool:
    """A recorded permission denial (exit 4): found in the text (an InvalidParameterValue quoting
    AccessDeniedAlerts counts, lot 129), except for a botocore error without an AWS answer, judged
    by its type (none is a denial: its text is a request URL, a profile name ...) (lot 182)."""
    _name, cls, _rest = _recorded_error(message)
    if cls is not None and cls.__name__ != 'WaiterError':
        return False
    return _mentions(message, PERMISSION_ERROR_CODES)


CONTAINED_MARKER = '(check continued'
ORGANIZATION_MARKER = 'organization:'
NOT_SCANNED_MARKER = 'account not scanned'
# "<check-id> [<region>]: ..." optionally prefixed by "<account>: " (organization scans).
_CHECK_FAILURE = re.compile(r'^(?:\d{12}: )?[a-z0-9]+-[a-z0-9]+-\d+ \[[^\]]*\]: ')
# A check or account that failed for these reasons failed because AWS could
# not answer (network, throttling after retries): "service unavailable" (5).
_TRANSIENT_CODES = TRANSIENT_ERROR_CODES


# "An error occurred (502) when calling ...": a 5xx / 429 whose body is no AWS
# error (a proxy's HTML page): botocore's code is the HTTP status. "(HTTP 500)":
# a 5xx / 429 with a service-specific code (InternalServerException ...); "(HTTP
# 403, not an AWS answer)": a page without AWS request id (error_utils.unanswered_note).
_HTTP_UNANSWERED = re.compile(r'An error occurred \((?:5\d\d|429)\)|\(HTTP (?:5\d\d|429)\)'
                       r'|\(HTTP \d\d\d, ' + re.escape(NOT_AN_AWS_ANSWER) + r'\)')


def is_unreachable_error(message) -> bool:
    """A recorded error meaning AWS could not answer: unreachable, failing (5xx)
    or throttling after the retries (exit 5 for a check that failed)."""
    text = str(message)
    if _local_failure(text) or _record_end(text).endswith(_CREDENTIAL_MARKERS):
        # a request never sent: a user agent, or credentials, http.client refused in a header
        # (an HTTPClientError record: review of lot 188), or a refresh answer botocore could not store
        return False
    return _mentions(text, _TRANSIENT_CODES) or bool(_HTTP_UNANSWERED.search(text))


def failed_check_count(errors) -> int:
    """Checks that failed or were incomplete: one per (account, check, region),
    whatever the number of messages; not accounts not scanned, organization
    aborts or plugin loader errors (reported on their own)."""
    keys = set()
    for error in errors or []:
        text = str(error)
        if NOT_SCANNED_MARKER in text or text.startswith((ORGANIZATION_MARKER, 'plugin loader:')):
            continue
        match = _CHECK_FAILURE.match(text)
        keys.add(match.group(0) if match else text)
    return len(keys)


def errors_hint(errors) -> str:
    """' (the AWS credentials failed)' / ' (e.g. missing permissions)' / ' (AWS could not be
    reached)' for a warning, in the order of the exit code."""
    # the errors failed_check_count counts: not an account's refused AssumeRole
    texts = [str(e) for e in errors or [] if NOT_SCANNED_MARKER not in str(e)
             and not str(e).startswith((ORGANIZATION_MARKER, 'plugin loader:'))]
    # The cause of the exit code first: credentials (3) rank above permissions (4) in
    # exit_code_for_errors (audit 51: one AccessDenied and eight ExpiredToken exited 3 with
    # "e.g. missing permissions"); never "AWS could not be reached" for a credentials failure (a
    # line break in the session token is an HTTPClientError record: review of lot 188).
    permission = any(_permission(t) for t in texts)
    if any(_credentials(t) for t in texts):
        return " (the AWS credentials failed; missing permissions too)" if permission else " (the AWS credentials failed)"
    if permission:
        return " (e.g. missing permissions)"
    if any(is_unreachable_error(t) for t in texts):
        return " (AWS could not be reached or did not answer in time)"
    return ""


def _failed_outright(message: str) -> bool:
    """A check that stopped (not contained), or an account that was not scanned."""
    if CONTAINED_MARKER in message:
        return False
    return NOT_SCANNED_MARKER in message or bool(_CHECK_FAILURE.match(message))


def exit_code_for_errors(errors: Iterable[str]) -> int:
    """Map ScanResult.errors strings to the documented exit code (0 if none apply).

    - credentials (3) and permission (4) errors count wherever they appear (credentials by
      the code of the first AWS answer, not by the names or answers its message quotes:
      _credentials);
    - service unavailable (5) only counts for a check that *failed*: an
      endpoint error a check contained and continued past (e.g. Bedrock in a
      region without a Bedrock endpoint) leaves the code alone;
    - a check that failed outright (not contained) or an organization account
      that was not scanned: 5 when AWS could not answer (timeout, throttling
      after retries), 1 otherwise (a plugin bug, an unexpected response ...):
      the scan is incomplete, it must not pass as a success (a region not
      enabled answers AuthFailure / InvalidClientTokenId: a permission error, 4);
    - an organization scan that could not start (access validation failed, no
      account to scan): 5 when AWS could not answer, 4 / 3 for a denial or
      credentials, otherwise a general error (1);
    - other contained errors (a resource that vanished, a malformed response)
      leave the code at 0: they are already reported as warnings.
    """
    errors = [str(e) for e in errors or []]
    if any(_credentials(e) for e in errors):
        return CREDENTIALS_ERROR
    if any(_permission(e) for e in errors):
        return PERMISSION_DENIED
    if any(_mentions(e, UNAVAILABLE_ERROR_CODES) and CONTAINED_MARKER not in e and not _local_failure(e)
           for e in errors):
        return SERVICE_UNAVAILABLE
    # An organization scan that could not start failed outright too: throttled
    # or unreachable Organizations is "service unavailable" (5), as for an account.
    failed = [e for e in errors if _failed_outright(e) or e.startswith(ORGANIZATION_MARKER)]
    if any(is_unreachable_error(e) for e in failed):
        return SERVICE_UNAVAILABLE
    if failed or any(e.startswith(ORGANIZATION_MARKER) for e in errors):
        return GENERAL_ERROR
    return SUCCESS
