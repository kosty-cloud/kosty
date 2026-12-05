"""Regression tests for lot 83 (3.13.1, 21st audit): core findings."""

from unittest.mock import MagicMock, patch

import pytest

from tests.test_regress_lot78_core import _cli


# --------------------------------------------------------------------------
# 1. Public exposure: timeouts and throttling are "AWS could not answer" too
# --------------------------------------------------------------------------

@pytest.mark.parametrize("make", [
    lambda: __import__("botocore.exceptions", fromlist=["x"]).ReadTimeoutError(endpoint_url="https://x"),
    lambda: __import__("botocore.exceptions", fromlist=["x"]).ClientError(
        {"Error": {"Code": "ThrottlingException", "Message": "slow down"}}, "List"),
])
def test_public_exposure_timeouts_fail_the_check(make):
    """Bug: only endpoint errors counted: every endpoint hanging exited 0.

    Lot 136 (maintainer's decision): the check no longer raises when its
    sections time out or throttle (one region down made the whole run exit 5);
    they are contained errors, as in every other check. Still holds: they are
    "AWS could not answer" errors, so a scan where every endpoint hangs or
    throttles exits 5 (the engine's rule, lot 132), not 0."""
    from kosty.core.engine import ScanEngine
    from kosty.core.exit_codes import exit_code_for_errors, is_unreachable_error
    from kosty.core.models import CheckMetadata, FindingType
    from kosty.providers.aws.error_utils import handle_check_error
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    error = make()

    def failing(self, *a, **k):
        handle_check_error(error)
        return []

    def check(session, region, **kwargs):
        return PublicExposureService().audit(MagicMock(), region, primary_region="us-east-1")
    entry = {"func": check, "metadata": CheckMetadata(check_id="aws-exposure-001", service="PublicExposure",
                                                      provider="aws", finding_type=FindingType.SECURITY)}
    names = [n for n in dir(PublicExposureService) if n.startswith("_check_")]
    with patch.multiple(PublicExposureService, **{n: failing for n in names}):
        _findings, errors = ScanEngine(max_workers=1)._run_tasks([(entry, "us-east-1")], object())
    assert errors and all(is_unreachable_error(e) for e in errors)
    assert exit_code_for_errors(errors) == 5


def test_handled_errors_keep_no_permission_error():
    """Bug (lot 81): every handled exception (traceback, response) was kept.

    Lot 136: handled_errors() (public exposure's per-region rule, its only user)
    is gone; the collector keeps no exception at all, only messages and keys."""
    from botocore.exceptions import ClientError, EndpointConnectionError
    from kosty.providers.aws import error_utils
    from kosty.providers.aws.error_utils import collect_contained_errors, handle_check_error
    assert not hasattr(error_utils, "handled_errors")
    with collect_contained_errors("t", "us-east-1") as collector:
        for _ in range(3):
            handle_check_error(ClientError({"Error": {"Code": "AccessDenied", "Message": "x"}}, "Get"))
            handle_check_error(EndpointConnectionError(endpoint_url="https://x"))
    kept = [v for v in vars(collector).values() if isinstance(v, BaseException)
            or isinstance(v, (list, set)) and any(isinstance(i, BaseException) for i in v)]
    assert kept == [] and len(collector.messages) == 2


# --------------------------------------------------------------------------
# 2. Counting failed checks, not messages; the hint
# --------------------------------------------------------------------------

def test_failed_check_count():
    from kosty.core.exit_codes import failed_check_count
    errors = ["aws-exposure-001 [us-east-1]: ClientError: AccessDenied (check continued)",
              "aws-exposure-001 [us-east-1]: EndpointConnectionError: x (check continued)",
              "aws-exposure-001 [eu-west-1]: EndpointConnectionError: x (check continued)",
              "111111111111: aws-ec2-001 [us-east-1]: ClientError: x",
              "plugin loader: Integrity check failed for _age.py",
              "222222222222: account not scanned: AccessDenied"]
    assert failed_check_count(errors) == 3


def test_errors_hint():
    from kosty.core.exit_codes import errors_hint
    assert "permissions" not in errors_hint(["aws-ec2-001 [us-east-1]: EndpointConnectionError: x"])
    assert "could not be reached" in errors_hint(["aws-ec2-001 [us-east-1]: EndpointConnectionError: x"])
    assert "permissions" in errors_hint(["aws-ec2-001 [us-east-1]: ClientError: AccessDenied"])


def test_completion_banner_is_not_clean_when_checks_failed(capsys):
    from kosty.core.engine_scanner import _print_completion
    _print_completion("Organization", 0, ["aws-ec2-001 [us-east-1]: EndpointConnectionError: x"])
    out = capsys.readouterr().out
    assert "✅" not in out and "1 check(s) could not run" in out
    _print_completion("Organization", 0, [])
    assert "✅ Organization scan completed!" in capsys.readouterr().out


# --------------------------------------------------------------------------
# 3. Every region excluded: exit 1 before any credentials lookup
# --------------------------------------------------------------------------

@pytest.mark.parametrize("args", [["ec2", "audit"], ["ai", "audit"]])
def test_every_region_excluded_before_credentials(tmp_path, monkeypatch, args):
    config = "default:\n  regions: [us-east-1]\n  aws_profile: nope\nexclude:\n  regions: [us-east-1]\n"
    with patch("kosty.core.config.ConfigManager.get_aws_session", side_effect=AssertionError("credentials read")):
        result = _cli(tmp_path, monkeypatch, args, config=config)
    assert result.exit_code == 1 and "Every requested region is excluded" in result.output


# --------------------------------------------------------------------------
# 4. --profiles summary: one line per failed profile
# --------------------------------------------------------------------------

def test_profiles_summary_error_is_one_line(capsys):
    from kosty.core.multi_profile_runner import MultiProfileRunner
    runner = MultiProfileRunner.__new__(MultiProfileRunner)
    summary = {"total_profiles": 1, "successful_profiles": 0, "failed_profiles": 1, "total_issues": 0,
               "total_savings": 0.0, "profiles": {},
               "errors": {"bad": {"error": "Invalid region: nowhere-1\n'max_workers' must be positive integer"}}}
    with patch.object(MultiProfileRunner, "_generate_summary", return_value=summary):
        runner.print_summary()
    out = capsys.readouterr().out
    assert "  [bad] Invalid region: nowhere-1; 'max_workers' must be positive integer" in out
