"""Exceptions raised by the Kosty configuration layer.

Kept separate from the rest of the codebase so callers can import
just what they need without pulling in the full config module.
"""


class ConfigValidationError(Exception):
    """Raised when kosty.yaml contains invalid values.

    The error message lists every problem found, not just the first one,
    so users can fix everything in a single pass.
    """


class EmptyRegionsError(ConfigValidationError):
    """kosty.yaml `regions: []` is the list a run would use (a config error, exit 1)."""


class ConfigNotFoundError(Exception):
    """Raised when an explicit --config-file path doesn't exist on disk."""


class SaveLocationError(Exception):
    """Raised when a --save-to local path is rejected.

    By default a destination that resolves outside the current working
    directory is refused; the opt-out (--allow-outside-cwd) lifts the check.
    """


class SidecarNotSaved(SaveLocationError):
    """The report was written, its .sha256 sidecar not (refused: a symbolic link, a hard link or
    a FIFO at its name; or an OS error: read-only, a directory, a full disk):
    "<report> saved without its .sha256: <reason><note>", the note saying what an OS error left
    at its name: a .sha256 that still matches the report, one that does not, or one not
    rewritten (reporter._sidecar_left_note; kosty removes nothing)."""

    def __init__(self, report: str, reason: Exception, note: str = ''):
        super().__init__(f"{report} saved without its .sha256: {reason}{note}")
        self.report = report


class ReportsNotSaved(SaveLocationError):
    """`audit --profiles`: some files not saved or saved without their .sha256, the others
    written. *failures*: one line per file ("[prod] JSON report not saved: ...")."""

    def __init__(self, failures):
        super().__init__('\n'.join(failures))
        self.failures = list(failures)


class AuthenticationError(Exception):
    """Raised when the configured credentials cannot produce an AWS session.

    Covers a failed AssumeRole (role_arn) and an unusable aws_profile. It used to
    be a bare SystemExit, which escaped `except Exception` in the multi-profile
    worker threads and aborted every other profile.
    """


class AWSUnavailableError(Exception):
    """AWS could not answer while building the session (STS throttled or unreachable).

    Service unavailable (exit 5), not a credentials error (exit 3): retrying later
    can work without changing anything.
    """
