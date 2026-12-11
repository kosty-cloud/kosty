"""Process exit codes, as documented in docs/CLI_REFERENCE.md ("Exit Codes").

0  success (findings do not change the exit code)
1  general error: invalid configuration, a report that could not be saved,
   a failed profile in `audit --profiles`
2  invalid arguments (raised by click itself)
3  AWS credentials error: no / expired credentials
4  permission denied: at least one check was refused by IAM
5  service unavailable: an AWS endpoint could not be reached

When several apply, the most fundamental wins: 3 > 4 > 5.
"""

import re
from typing import Iterable

from kosty.providers.aws.error_utils import (
    CREDENTIAL_ERROR_CODES, NOT_AN_AWS_ANSWER, PERMISSION_ERROR_CODES, TRANSIENT_ERROR_CODES, UNAVAILABLE_ERROR_CODES,
)

SUCCESS = 0
GENERAL_ERROR = 1
INVALID_ARGUMENTS = 2
CREDENTIALS_ERROR = 3
PERMISSION_DENIED = 4
SERVICE_UNAVAILABLE = 5


def _mentions(message: str, codes) -> bool:
    return any(code in message for code in codes)


# botocore's ClientError text: "An error occurred (<Code>) when calling the <Op> operation
# [(reached max retries: N)]: <the AWS message>"
_AWS_ANSWER = re.compile(r'An error occurred \(([^)]*)\) when calling the \S+ operation')


def _credentials(message: str) -> bool:
    """A recorded error meaning the credentials failed (exit 3). An AWS answer is one by its
    error code, never by its message, which quotes the user's names (an SCP named
    ExpiredTokenGuard in an UnauthorizedOperation, a tag value ExpiredTokenCleanup in an
    InvalidParameterValue: 3 where 4 and 0 were right); the text before the first answer
    (the error type, an organization or account prefix) and a message recording no AWS
    answer (NoCredentialsError, SSOTokenLoadError ...) are read as before."""
    answers = list(_AWS_ANSWER.finditer(message))
    if not answers:
        return _mentions(message, CREDENTIAL_ERROR_CODES)
    return (any(answer.group(1) in CREDENTIAL_ERROR_CODES for answer in answers)
            or _mentions(message[:answers[0].start()], CREDENTIAL_ERROR_CODES))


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
    """' (e.g. missing permissions)' / ' (AWS could not be reached)' for a warning."""
    # the errors failed_check_count counts: not an account's refused AssumeRole
    texts = [str(e) for e in errors or [] if NOT_SCANNED_MARKER not in str(e)
             and not str(e).startswith((ORGANIZATION_MARKER, 'plugin loader:'))]
    if any(_mentions(t, PERMISSION_ERROR_CODES) for t in texts):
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
      the code of an AWS answer, not by the names its message quotes: _credentials);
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
    if any(_mentions(e, PERMISSION_ERROR_CODES) for e in errors):
        return PERMISSION_DENIED
    if any(_mentions(e, UNAVAILABLE_ERROR_CODES) and CONTAINED_MARKER not in e for e in errors):
        return SERVICE_UNAVAILABLE
    # An organization scan that could not start failed outright too: throttled
    # or unreachable Organizations is "service unavailable" (5), as for an account.
    failed = [e for e in errors if _failed_outright(e) or e.startswith(ORGANIZATION_MARKER)]
    if any(is_unreachable_error(e) for e in failed):
        return SERVICE_UNAVAILABLE
    if failed or any(e.startswith(ORGANIZATION_MARKER) for e in errors):
        return GENERAL_ERROR
    return SUCCESS
