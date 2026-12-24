"""Regression test for lot 199 (3.14, axe A review follow-up).

The baseline filter in EngineScanner._feed_reporter passed a Finding's raw fields
to finding_fingerprint, whose NUL-join requires str. A shipped check never leaves
one None, but a third-party plugin check could — and the write/dict path
(baseline.identity_of) already str()-coerces. So a `--baseline` run on such a
finding crashed with TypeError, while --write-baseline on the same finding wrote
''. Both sides must agree and neither must crash.
"""

from kosty.core import baseline as bl
from kosty.core.engine_scanner import EngineScanner
from kosty.core.models import Finding, FindingType, Severity


def _finding_with_none_fields():
    # account_id and region unset (a plugin check that forgot to set them)
    return Finding(
        check_id="aws-x-001", service="ec2", resource_id="i-x", region=None,
        account_id=None, issue="issue", severity=Severity.HIGH, finding_type=FindingType.SECURITY,
    )


def _scanner(baseline):
    return EngineScanner(False, ['us-east-1'], 5, load_plugins=False, baseline=baseline)


def _count(reporter):
    return sum(cmd['count'] for acc in reporter.results.values()
               for svc in acc.values() for cmd in svc.values())


def test_baseline_filter_does_not_crash_on_none_fields():
    """A finding with None account_id/region + a non-matching baseline: no TypeError,
    and the finding is kept (it is not in the baseline)."""
    f = _finding_with_none_fields()
    scanner = _scanner({"some-other-fingerprint"})
    scanner._feed_reporter([f])                 # must not raise
    assert _count(scanner.reporter) == 1 and scanner.baseline_suppressed == 0


def test_engine_and_dict_fingerprints_agree_on_none_fields():
    """The engine filter and the write/dict path compute the same fingerprint even
    when fields are None, so --write-baseline then --baseline round-trips."""
    f = _finding_with_none_fields()
    dict_fp = bl.fingerprint_of(f.to_dict())    # what --write-baseline records
    scanner = _scanner({dict_fp})               # a baseline built from that finding
    scanner._feed_reporter([f])
    assert _count(scanner.reporter) == 0 and scanner.baseline_suppressed == 1
