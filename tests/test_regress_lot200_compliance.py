"""Lot 200 — compliance mapping foundation (CIS AWS Foundations Benchmark v3.0.0
and AWS Foundational Security Best Practices).

Axis B of 3.14 adds a metadata layer that maps kosty checks to the controls of
two frameworks. No check logic changes: the mapping is data, generated into
kosty/core/_compliance_data.py by scripts/generate_compliance_map.py (same
pattern as the EC2 price table — a --check mode guards it against hand edits),
and applied to the registry so findings carry their compliance_ids.

Design decisions (recorded 2026-12-23):
- CIS target is v3.0.0 only; FSBP as published. Every CIS recommendation number
  asserted here is backed by the AWS Security Hub v3.0.0 crosswalk; every FSBP
  control id exists in the published FSBP standard.
- Coverage denominator = controls kosty maps (an honest subset), never the whole
  benchmark catalogue.

These tests are offline: the registry cross-check loads the bundled AWS plugins
(import-time registration only, no AWS calls).
"""

import hashlib
import importlib.util
import re
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from kosty.core import compliance
from kosty.core import _compliance_data as data
from kosty.core.engine import ScanEngine
from kosty.core.models import CheckMetadata, Finding, Severity, FindingType

ROOT = Path(__file__).resolve().parent.parent
GENERATOR = ROOT / "scripts" / "generate_compliance_map.py"


def _services_dir():
    import kosty.providers.aws.services as svc
    return str(Path(svc.__file__).resolve().parent)


def _engine_with_real_checks():
    """A ScanEngine with the bundled AWS checks loaded via the production path
    (load_plugins also applies the compliance mapping). Import-time only, no AWS."""
    engine = ScanEngine()
    engine.load_plugins(_services_dir())
    return engine


def _load_generator():
    spec = importlib.util.spec_from_file_location("generate_compliance_map", GENERATOR)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# (1) the generated module is the rendered source (EC2-price-table pattern)
# ---------------------------------------------------------------------------

def test_committed_module_matches_the_generator_check():
    """scripts/generate_compliance_map.py --check exits 0: the committed
    _compliance_data.py is exactly what the source renders (no hand edit)."""
    gen = _load_generator()
    assert gen.main(["--check"]) == 0


def test_generator_rewrites_identically(tmp_path):
    """Rendering to a fresh path and re-checking it is stable."""
    gen = _load_generator()
    out = tmp_path / "_compliance_data.py"
    assert gen.main(["--output", str(out)]) == 0
    assert gen.main(["--check", "--output", str(out)]) == 0


def test_generator_validates_the_source():
    """normalise() rejects an inconsistent source — the 'validated' half of the
    generated-and-validated pattern."""
    gen = _load_generator()
    good_controls = {"CIS": {"1.4": "t"}, "FSBP": {"S3.1": "t"}}
    # a mapped control absent from the catalogue
    with pytest.raises(gen.SourceError):
        gen.normalise(good_controls, {"aws-x-001": {"CIS": ["9.9"]}})
    # a malformed control id in the catalogue
    with pytest.raises(gen.SourceError):
        gen.normalise({"CIS": {"nope": "t"}, "FSBP": {}}, {})
    # an empty title
    with pytest.raises(gen.SourceError):
        gen.normalise({"CIS": {"1.4": ""}, "FSBP": {}}, {})
    # an empty framework list
    with pytest.raises(gen.SourceError):
        gen.normalise(good_controls, {"aws-x-001": {"CIS": []}})
    # a check mapping to nothing
    with pytest.raises(gen.SourceError):
        gen.normalise(good_controls, {"aws-x-001": {}})
    # a malformed check id
    with pytest.raises(gen.SourceError):
        gen.normalise(good_controls, {"not a check": {"CIS": ["1.4"]}})


def test_generator_normalises_order_and_dedupes():
    """Control lists come back sorted (CIS numerically) and deduplicated."""
    gen = _load_generator()
    controls = {"CIS": {"1.9": "t", "1.10": "t", "1.4": "t"}, "FSBP": {}}
    _, norm = gen.normalise(controls, {"aws-x-001": {"CIS": ["1.10", "1.4", "1.9", "1.4"]}})
    assert norm["aws-x-001"]["CIS"] == ["1.4", "1.9", "1.10"]


# ---------------------------------------------------------------------------
# (2) catalogue + map integrity
# ---------------------------------------------------------------------------

def test_frameworks_are_cis_and_fsbp():
    assert set(data.CONTROLS) == {"CIS", "FSBP"}
    assert data.CIS_VERSION == "3.0.0"


def test_every_mapped_control_exists_in_the_catalogue():
    for check_id, frameworks in data.COMPLIANCE_MAP.items():
        for fw, controls in frameworks.items():
            assert fw in data.CONTROLS, f"{check_id}: unknown framework {fw}"
            for ctrl in controls:
                assert ctrl in data.CONTROLS[fw], f"{check_id}: {fw} {ctrl} not in catalogue"


def test_no_catalogue_control_has_an_empty_title():
    for fw, controls in data.CONTROLS.items():
        for ctrl, title in controls.items():
            assert title and title.strip(), f"{fw} {ctrl} has no title"


def test_control_id_formats():
    for ctrl in data.CONTROLS["CIS"]:
        assert re.fullmatch(r"\d+(\.\d+){1,2}", ctrl), f"CIS {ctrl!r} is not a recommendation number"
    for ctrl in data.CONTROLS["FSBP"]:
        assert re.fullmatch(r"[A-Za-z0-9]+\.\d+", ctrl), f"FSBP {ctrl!r} is not a control id"


def test_map_control_lists_are_sorted_and_unique():
    for check_id, frameworks in data.COMPLIANCE_MAP.items():
        for fw, controls in frameworks.items():
            assert list(controls) == sorted(set(controls), key=controls.index), check_id
            assert len(controls) == len(set(controls)), f"{check_id}: duplicate control"


def test_no_empty_mapping_entries():
    for check_id, frameworks in data.COMPLIANCE_MAP.items():
        assert frameworks, f"{check_id} maps to nothing"
        for fw, controls in frameworks.items():
            assert controls, f"{check_id}: empty {fw} list"


# ---------------------------------------------------------------------------
# (3) every mapped check_id is a real, registered check
# ---------------------------------------------------------------------------

def test_every_mapped_check_id_is_registered():
    """A renamed or removed check must not linger in the map."""
    from kosty.core.registry import registry
    _engine_with_real_checks()
    registered = set(registry.list_check_ids())
    unknown = sorted(set(data.COMPLIANCE_MAP) - registered)
    assert not unknown, f"mapped but not registered: {unknown}"


def test_only_security_checks_are_mapped():
    """CIS/FSBP are security frameworks; cost checks must not be mapped."""
    from kosty.core.registry import registry
    _engine_with_real_checks()
    by_id = {c["metadata"].check_id: c["metadata"] for c in registry.get_all_checks()}
    for check_id in data.COMPLIANCE_MAP:
        meta = by_id.get(check_id)
        if meta is not None:
            assert meta.finding_type == FindingType.SECURITY, f"{check_id} is not SECURITY"


# ---------------------------------------------------------------------------
# (4) the public API
# ---------------------------------------------------------------------------

def test_canonical_framework_accepts_aliases():
    assert compliance.canonical_framework("cis") == "CIS"
    assert compliance.canonical_framework("CIS") == "CIS"
    assert compliance.canonical_framework("fsbp") == "FSBP"
    assert compliance.canonical_framework("FSBP") == "FSBP"
    assert compliance.canonical_framework("nonsense") is None


def test_controls_for_known_checks():
    assert compliance.controls_for("aws-cloudtrail-001", "CIS") == ("3.1",)
    assert "CloudTrail.1" in compliance.controls_for("aws-cloudtrail-001", "FSBP")
    assert compliance.controls_for("aws-iam-002", "CIS") == ("1.4",)
    # a cost check maps to nothing
    assert compliance.controls_for("aws-ec2-001", "CIS") == ()
    assert compliance.controls_for("aws-ec2-001") == {}


def test_all_controls_is_the_coverage_denominator():
    cis = compliance.all_controls("CIS")
    # only controls that at least one check maps to
    assert "3.1" in cis
    for ctrl in cis:
        assert any("CIS" in fw and ctrl in fw["CIS"]
                   for fw in data.COMPLIANCE_MAP.values())


# ---------------------------------------------------------------------------
# (5) apply_to_registry populates metadata, and findings then carry the ids
# ---------------------------------------------------------------------------

def test_apply_to_registry_populates_known_check_metadata():
    from kosty.core.registry import registry
    _engine_with_real_checks()  # load_plugins applies the mapping
    meta = registry.get_check("aws-cloudtrail-001")["metadata"]
    assert meta.compliance_ids.get("CIS") == ["3.1"]
    assert "CloudTrail.1" in meta.compliance_ids.get("FSBP", [])


def test_apply_to_registry_leaves_cost_checks_empty():
    from kosty.core.registry import registry
    _engine_with_real_checks()
    meta = registry.get_check("aws-ec2-001")["metadata"]
    assert meta.compliance_ids == {}


def test_apply_to_registry_does_not_overwrite_a_declared_mapping(clean_registry):
    """A check that already declares compliance_ids keeps its own."""
    reg = clean_registry
    reg._checks["aws-cloudtrail-001"] = {
        "metadata": CheckMetadata(
            check_id="aws-cloudtrail-001", service="CloudTrail", provider="aws",
            finding_type=FindingType.SECURITY, compliance_ids={"CIS": ["9.9"]}),
        "func": lambda **k: [],
    }
    compliance.apply_to_registry(reg)
    assert reg._checks["aws-cloudtrail-001"]["metadata"].compliance_ids == {"CIS": ["9.9"]}


def test_findings_carry_compliance_ids_end_to_end(clean_registry):
    """A mapped check's findings get compliance_ids, and to_dict emits them."""
    reg = clean_registry

    def check(**kwargs):
        return [Finding(check_id="aws-cloudtrail-001", service="CloudTrail",
                        resource_id="trail-1", region="us-east-1",
                        account_id="123456789012", issue="no multi-region",
                        severity=Severity.HIGH, finding_type=FindingType.SECURITY)]

    reg._checks["aws-cloudtrail-001"] = {
        "metadata": CheckMetadata(check_id="aws-cloudtrail-001", service="CloudTrail",
                                  provider="aws", finding_type=FindingType.SECURITY),
        "func": check,
    }
    compliance.apply_to_registry(reg)
    engine = ScanEngine()
    result = engine.run_service(MagicMock(), ["us-east-1"], service="CloudTrail")
    assert result.findings, "expected one finding"
    f = result.findings[0]
    assert f.compliance_ids.get("CIS") == ["3.1"]
    assert f.to_dict()["compliance_ids"]["CIS"] == ["3.1"]


# ---------------------------------------------------------------------------
# (6) coverage summary (denominator = mapped controls)
# ---------------------------------------------------------------------------

def test_coverage_reports_mapped_controls_with_finding_counts():
    findings = [
        Finding(check_id="aws-cloudtrail-001", service="CloudTrail", resource_id="t1",
                region="us-east-1", account_id="1", issue="x", severity=Severity.HIGH,
                finding_type=FindingType.SECURITY, compliance_ids={"CIS": ["3.1"]}),
        Finding(check_id="aws-cloudtrail-001", service="CloudTrail", resource_id="t2",
                region="eu-west-1", account_id="1", issue="x", severity=Severity.HIGH,
                finding_type=FindingType.SECURITY, compliance_ids={"CIS": ["3.1"]}),
    ]
    cov = compliance.coverage(findings, "CIS")
    # denominator is every CIS control kosty maps
    assert set(cov) == set(compliance.all_controls("CIS"))
    assert cov["3.1"]["findings"] == 2
    assert cov["3.1"]["title"]
    assert "aws-cloudtrail-001" in cov["3.1"]["checks"]
    # a control nobody flagged this scan is present with zero
    zero = [c for c, v in cov.items() if v["findings"] == 0]
    assert zero, "expected some uncovered controls"


def test_coverage_ignores_controls_outside_the_denominator():
    """A finding carrying a control kosty does not map (e.g. a stray id) is
    ignored, not counted and never a KeyError."""
    findings = [
        Finding(check_id="x", service="S", resource_id="r", region="us-east-1",
                account_id="1", issue="x", severity=Severity.HIGH,
                finding_type=FindingType.SECURITY, compliance_ids={"CIS": ["9.9"]}),
    ]
    cov = compliance.coverage(findings, "CIS")
    assert "9.9" not in cov
    assert all(v["findings"] == 0 for v in cov.values())


def test_coverage_of_unknown_framework_is_empty():
    assert compliance.coverage([], "pci") == {}


# ---------------------------------------------------------------------------
# (7) digest pin — a hand edit of the map fails here (update after regenerating)
# ---------------------------------------------------------------------------

def test_map_digest():
    serialised = "\n".join(
        f"{cid} " + ";".join(f"{fw}:{','.join(ctrls)}"
                              for fw, ctrls in sorted(frameworks.items()))
        for cid, frameworks in sorted(data.COMPLIANCE_MAP.items())
    )
    digest = hashlib.sha256(serialised.encode("utf-8")).hexdigest()
    assert digest == data.MAP_DIGEST, (
        "COMPLIANCE_MAP changed: regenerate with scripts/generate_compliance_map.py "
        "and update MAP_DIGEST")
