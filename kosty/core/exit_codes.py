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

from typing import Iterable

from kosty.providers.aws.error_utils import (
    CREDENTIAL_ERROR_CODES, PERMISSION_ERROR_CODES, UNAVAILABLE_ERROR_CODES,
)

SUCCESS = 0
GENERAL_ERROR = 1
INVALID_ARGUMENTS = 2
CREDENTIALS_ERROR = 3
PERMISSION_DENIED = 4
SERVICE_UNAVAILABLE = 5


def _mentions(message: str, codes) -> bool:
    return any(code in message for code in codes)


CONTAINED_MARKER = '(check continued'
ORGANIZATION_MARKER = 'organization:'


def exit_code_for_errors(errors: Iterable[str]) -> int:
    """Map ScanResult.errors strings to the documented exit code (0 if none apply).

    - credentials (3) and permission (4) errors count wherever they appear;
    - service unavailable (5) only counts for a check that *failed*: an
      endpoint error a check contained and continued past (e.g. Bedrock in a
      region without a Bedrock endpoint) leaves the code alone;
    - an organization scan that could not start (access validation failed, no
      account to scan) is a general error (1);
    - other contained errors (a resource that vanished, a malformed response)
      leave the code at 0: they are already reported as warnings.
    """
    errors = [str(e) for e in errors or []]
    if any(_mentions(e, CREDENTIAL_ERROR_CODES) for e in errors):
        return CREDENTIALS_ERROR
    if any(_mentions(e, PERMISSION_ERROR_CODES) for e in errors):
        return PERMISSION_DENIED
    if any(_mentions(e, UNAVAILABLE_ERROR_CODES) and CONTAINED_MARKER not in e for e in errors):
        return SERVICE_UNAVAILABLE
    if any(e.startswith(ORGANIZATION_MARKER) for e in errors):
        return GENERAL_ERROR
    return SUCCESS
