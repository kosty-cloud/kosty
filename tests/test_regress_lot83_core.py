"""Regression tests for lot 83 (3.13.1, 21st audit): core findings."""

from unittest.mock import MagicMock, patch

import pytest

from tests.test_regress_lot78_core import _cli


# --------------------------------------------------------------------------
# 1. Public exposure: timeouts and throttling fail the check too
# --------------------------------------------------------------------------

@pytest.mark.parametrize("make", [
    lambda: __import__("botocore.exceptions", fromlist=["x"]).ReadTimeoutError(endpoint_url="https://x"),
    lambda: __import__("botocore.exceptions", fromlist=["x"]).ClientError(
        {"Error": {"Code": "ThrottlingException", "Message": "slow down"}}, "List"),
])
def test_public_exposure_timeouts_fail_the_check(make):
    """Bug: only endpoint errors counted: every endpoint hanging exited 0."""
    from kosty.providers.aws.error_utils import collect_contained_errors, handle_check_error
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    error = make()

    def failing(self, *a, **k):
        handle_check_error(error)
        return []
    names = [n for n in dir(PublicExposureService) if n.startswith("_check_")]
    with patch.multiple(PublicExposureService, **{n: failing for n in names}):
        with collect_contained_errors("aws-exposure-001", "us-east-1"):
            with pytest.raises(type(error)):
                PublicExposureService().audit(MagicMock(), "us-east-1", primary_region="us-east-1")


def test_handled_errors_keep_no_permission_error():
    """Bug (lot 81): every handled exception (traceback, response) was kept."""
    from botocore.exceptions import ClientError
    from kosty.providers.aws.error_utils import collect_contained_errors, handle_check_error, handled_errors
    with collect_contained_errors("t", "us-east-1"):
        for _ in range(3):
            handle_check_error(ClientError({"Error": {"Code": "AccessDenied", "Message": "x"}}, "Get"))
        assert handled_errors() == [None, None, None]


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
