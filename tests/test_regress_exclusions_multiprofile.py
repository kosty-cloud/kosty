"""Regression tests: `exclude.services` and multi-profile isolation.

Offline: plugin loading is patched out and the registry holds stub checks
that record whether they were called, so no AWS API is involved.
"""

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from kosty.core.engine_scanner import EngineScanner
from kosty.core.models import CheckMetadata, Finding, FindingType, Severity


def _stub_check(registry, calls, check_id, service, region_scope='regional'):
    def check(session, region, **kwargs):
        calls.append(service)
        return [Finding(check_id=check_id, service=service, resource_id=f"{service}-1",
                        region=region, account_id="111111111111", issue="stub",
                        severity=Severity.LOW, finding_type=FindingType.SECURITY)]

    registry._checks[check_id] = {
        'metadata': CheckMetadata(check_id=check_id, service=service, provider="aws",
                                  finding_type=FindingType.SECURITY, region_scope=region_scope),
        'func': check,
    }


def _config(tmp_path, text):
    from kosty.core.config import ConfigManager
    path = tmp_path / "kosty.yaml"
    path.write_text(text)
    return ConfigManager(config_file=str(path))


@pytest.fixture
def stub_registry(clean_registry):
    calls = []
    _stub_check(clean_registry, calls, "t-iam-1", "IAM", region_scope='global')
    _stub_check(clean_registry, calls, "t-s3-1", "S3", region_scope='global')
    _stub_check(clean_registry, calls, "t-pe-1", "PublicExposure")
    return calls


def _scanner(cm, organization=False):
    with patch.object(EngineScanner, "_load_plugins"):
        return EngineScanner(organization, ["us-east-1"], 2, config_manager=cm, session=MagicMock())


def test_excluded_service_is_not_executed_single_account(tmp_path, stub_registry):
    """Bug: `exclude.services: [iam]` printed 'excluded' but the IAM checks still ran
    (engine.run got services=None) and IAM findings reached the report.
    Expected: excluded checks are never called and produce nothing."""
    cm = _config(tmp_path, "default: {}\nexclude:\n  services: [iam]\n")
    scanner = _scanner(cm)
    reporter = asyncio.run(scanner.run_comprehensive_scan())
    assert "IAM" not in stub_registry
    assert "S3" in stub_registry
    services = {svc for acc in reporter.results.values() for svc in acc}
    assert "iam" not in services and "s3" in services


def test_excluded_service_is_not_executed_in_organization(tmp_path, stub_registry):
    """Bug: org scans ran excluded checks (API calls, errors) and only dropped
    their findings afterwards."""
    cm = _config(tmp_path, "default: {}\nexclude:\n  services: [iam]\n")
    scanner = _scanner(cm, organization=True)
    with patch.object(EngineScanner, "_validate_organization_access", AsyncMock(return_value=True)), \
            patch.object(EngineScanner, "_list_org_accounts", AsyncMock(return_value=["111111111111"])), \
            patch.object(EngineScanner, "_assume_role", AsyncMock(return_value=MagicMock())):
        asyncio.run(scanner.run_comprehensive_scan())
    assert "IAM" not in stub_registry
    assert "S3" in stub_registry


@pytest.mark.parametrize("name", ["public_exposure", "publicexposure", "PublicExposure"])
def test_public_exposure_exclusion_spellings(tmp_path, stub_registry, name):
    """Bug: `public_exposure` validated but matched nothing (registry name is
    'PublicExposure'), so excluding it did nothing."""
    cm = _config(tmp_path, f"default: {{}}\nexclude:\n  services: [{name}]\n")
    asyncio.run(_scanner(cm).run_comprehensive_scan())
    assert "PublicExposure" not in stub_registry


def test_progress_total_matches_checks_executed(tmp_path, stub_registry):
    cm = _config(tmp_path, "default: {}\nexclude:\n  services: [iam]\n")
    scanner = _scanner(cm)
    updates = []
    with patch("kosty.core.engine_scanner.SingleAccountProgress") as progress_cls:
        progress_cls.return_value.update.side_effect = updates.append
        asyncio.run(scanner.run_comprehensive_scan())
        total = progress_cls.call_args[0][0]
    assert total == len(updates) == 2


# --------------------------------------------------------------------------
# multi-profile
# --------------------------------------------------------------------------

MULTI = """default: {}
profiles:
  good:
    regions: [us-east-1]
  broken:
    aws_profile: does-not-exist
  also.good:
    regions: [eu-west-1]
  also_good:
    regions: [eu-west-2]
"""


def _fake_scanner(*args, **kwargs):
    scanner = MagicMock()

    async def _scan():
        reporter = MagicMock()
        reporter.results = {"111111111111": {"s3": {"audit": {"count": 1, "monthly_savings": 0, "items": []}}}}
        return reporter

    scanner.run_comprehensive_scan.side_effect = _scan
    return scanner


def _session_or_exit(self, region=None):
    if self.profile == "broken":
        raise SystemExit(1)
    return MagicMock()


def test_one_broken_profile_does_not_abort_the_others(tmp_path):
    """Bug: get_aws_session raised SystemExit in a worker thread; `except Exception`
    did not catch it, so one bad profile killed the whole run with no summary.
    Expected: the bad profile is reported as failed, the others succeed."""
    from kosty.core.multi_profile_runner import MultiProfileRunner
    path = tmp_path / "kosty.yaml"
    path.write_text(MULTI)
    with patch("kosty.core.config.ConfigManager.get_aws_session", _session_or_exit), \
            patch("kosty.core.multi_profile_runner.EngineScanner", side_effect=_fake_scanner):
        runner = MultiProfileRunner(config_file=str(path))
        summary = runner.run_parallel({}, max_parallel=2)
    assert set(runner.errors) == {"broken"}
    assert {"good", "also.good", "also_good", "default"} <= set(runner.results)
    assert summary['failed_profiles'] == 1


def test_profile_reports_do_not_overwrite_each_other(tmp_path, monkeypatch):
    """Bug: profiles 'also.good' and 'also_good' sanitised to the same filename."""
    from kosty.core.multi_profile_runner import MultiProfileRunner
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "kosty.yaml"
    path.write_text(MULTI)
    with patch("kosty.core.config.ConfigManager.get_aws_session", _session_or_exit), \
            patch("kosty.core.multi_profile_runner.EngineScanner", side_effect=_fake_scanner):
        runner = MultiProfileRunner(config_file=str(path))
        runner.run_parallel({}, max_parallel=1)
        files = runner.save_reports(output_format='json', output_dir=str(tmp_path / "out"))
    json_reports = [f for f in files if "kosty_audit_" in f]
    assert len(json_reports) == len(set(json_reports)) == len(runner.results)


def test_profiles_save_to_is_honoured(tmp_path, monkeypatch):
    """Bug: `kosty audit --profiles --save-to DIR` ignored --save-to (always ./output)."""
    from click.testing import CliRunner
    from kosty.cli import cli
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "kosty.yaml"
    path.write_text("default: {}\nprofiles:\n  good: {}\n")
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=MagicMock()), \
            patch("kosty.core.multi_profile_runner.EngineScanner", side_effect=_fake_scanner):
        outcome = CliRunner().invoke(cli, ["--config-file", str(path), "audit", "--profiles",
                                           "--output", "json", "--save-to", "reports_dir"])
    assert outcome.exit_code == 0, outcome.output
    assert list((tmp_path / "reports_dir").glob("kosty_summary_*.json"))
    assert not (tmp_path / "output").exists()


def test_profiles_mode_honours_region_flag(tmp_path):
    from kosty.core.multi_profile_runner import MultiProfileRunner
    path = tmp_path / "kosty.yaml"
    path.write_text("default:\n  regions: [eu-west-1]\n")
    built = []

    def _record(organization, regions, *a, **kw):
        built.append(list(regions))
        return _fake_scanner()

    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=MagicMock()), \
            patch("kosty.core.multi_profile_runner.EngineScanner", side_effect=_record):
        MultiProfileRunner(config_file=str(path)).run_parallel({'region': 'eu-west-3'}, max_parallel=1)
    assert built == [["eu-west-3"]]
