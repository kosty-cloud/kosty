"""Lot 202 (3.14, axis B) — review hardening: findings must not share one mutable
``compliance_ids`` object.

The engine attaches ``metadata.compliance_ids`` to every finding of a mapped
check that does not set its own (engine._run_check). It previously assigned the
*same* dict (and its lists) to each finding, and the per-check metadata keeps
that dict across the whole scan (and, with --profiles, across profiles). No
current code mutates a finding's compliance_ids in place, so it was latent — but
a single ``finding.compliance_ids[fw].append(...)`` would then leak across every
finding of the check and into the metadata, corrupting later findings/profiles.

The fix copies on assign: each finding gets its own dict with its own lists,
independent of the metadata and of the other findings.

Offline: a stub check returns two findings; no boto3/network.
"""

from unittest.mock import MagicMock

from kosty.core.engine import ScanEngine
from kosty.core.models import CheckMetadata, Finding, FindingType, Severity


def _register(reg, check_id, func, compliance_ids):
    reg._checks[check_id] = {
        "metadata": CheckMetadata(check_id=check_id, service="CloudTrail", provider="aws",
                                  finding_type=FindingType.SECURITY,
                                  compliance_ids=compliance_ids),
        "func": func,
    }


def _finding(resource):
    return Finding(check_id="aws-cloudtrail-001", service="CloudTrail", resource_id=resource,
                   region="us-east-1", account_id="123456789012", issue="x",
                   severity=Severity.HIGH, finding_type=FindingType.SECURITY)


def test_each_finding_gets_an_independent_compliance_ids(clean_registry):
    reg = clean_registry
    _register(reg, "aws-cloudtrail-001", lambda **k: [_finding("t1"), _finding("t2")],
              {"CIS": ["3.1"], "FSBP": ["CloudTrail.1"]})
    engine = ScanEngine()
    result = engine.run_service(MagicMock(), ["us-east-1"], service="CloudTrail")

    assert len(result.findings) == 2
    f1, f2 = result.findings
    assert f1.compliance_ids == {"CIS": ["3.1"], "FSBP": ["CloudTrail.1"]}
    assert f2.compliance_ids == f1.compliance_ids
    # distinct dict objects and distinct list objects
    assert f1.compliance_ids is not f2.compliance_ids
    assert f1.compliance_ids["CIS"] is not f2.compliance_ids["CIS"]

    # and distinct from the registry metadata, so a scan never mutates it
    meta_ids = reg._checks["aws-cloudtrail-001"]["metadata"].compliance_ids
    assert f1.compliance_ids is not meta_ids
    assert f1.compliance_ids["CIS"] is not meta_ids["CIS"]


def test_mutating_one_finding_does_not_leak(clean_registry):
    reg = clean_registry
    _register(reg, "aws-cloudtrail-001", lambda **k: [_finding("t1"), _finding("t2")],
              {"CIS": ["3.1"]})
    engine = ScanEngine()
    result = engine.run_service(MagicMock(), ["us-east-1"], service="CloudTrail")
    f1, f2 = result.findings

    f1.compliance_ids["CIS"].append("9.9")
    f1.compliance_ids["PCI"] = ["x"]

    # the other finding and the registry metadata are untouched
    assert f2.compliance_ids == {"CIS": ["3.1"]}
    assert reg._checks["aws-cloudtrail-001"]["metadata"].compliance_ids == {"CIS": ["3.1"]}


def test_findings_with_their_own_mapping_are_not_overwritten(clean_registry):
    """A check that returns findings already carrying compliance_ids keeps them."""
    reg = clean_registry

    def check(**k):
        f = _finding("t1")
        f.compliance_ids = {"CIS": ["own"]}
        return [f]

    _register(reg, "aws-cloudtrail-001", check, {"CIS": ["3.1"]})
    engine = ScanEngine()
    result = engine.run_service(MagicMock(), ["us-east-1"], service="CloudTrail")
    assert result.findings[0].compliance_ids == {"CIS": ["own"]}
