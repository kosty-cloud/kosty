"""Regression tests for lot 86 (3.13.1, 22nd audit): core findings."""

from unittest.mock import MagicMock

import pytest

from kosty.core.models import Finding, FindingType, Severity


# --------------------------------------------------------------------------
# 1. Refused plugins: named, never counted as checks, never an empty subject
# --------------------------------------------------------------------------

def test_engine_names_loader_errors():
    """Bug (lot 83): `kosty audit` counted a refused plugin as a failed check
    (the engine added the loader's message without its prefix)."""
    from kosty.core.engine import ScanEngine
    from kosty.core.exit_codes import failed_check_count
    engine = ScanEngine(max_workers=1)
    engine._loader._errors.append("Integrity check failed: check_old_ami.py")
    result = engine.run(MagicMock(), ["us-east-1"], services=["NoSuchService"])
    assert result.errors == ["plugin loader: Integrity check failed: check_old_ami.py"]
    assert failed_check_count(result.errors) == 0


def test_per_service_message_names_refused_plugins(capsys):
    """Bug (lot 83): "no issues found by the checks that completed;  could not run"."""
    from kosty.cli.utils import _output_findings
    _output_findings([], "eip", "console", None, errors=["plugin loader: Integrity check failed: x.py"])
    out = capsys.readouterr().out
    assert "1 file(s) refused by the plugin loader could not run" in out   # lot 91 wording


# --------------------------------------------------------------------------
# 2. The hint reads the errors that are counted
# --------------------------------------------------------------------------

def test_hint_ignores_accounts_not_scanned():
    from kosty.core.exit_codes import errors_hint
    errors = ["111111111111: aws-ec2-001 [us-east-1]: EndpointConnectionError: x",
              "222222222222: account not scanned: ClientError: AccessDenied when calling AssumeRole"]
    assert "permissions" not in errors_hint(errors) and "could not be reached" in errors_hint(errors)


# --------------------------------------------------------------------------
# 3. Banner: accounts not scanned; --profiles label
# --------------------------------------------------------------------------

def test_banner_names_accounts_not_scanned(capsys):
    from kosty.core.engine_scanner import _print_completion
    _print_completion("Organization", 0, ["222222222222: account not scanned: AccessDenied"], "[prod] ")
    out = capsys.readouterr().out
    assert "✅" not in out and "[prod] Organization scan completed: 1 account(s) not scanned" in out


def test_profiles_scanner_is_labelled():
    import inspect
    from kosty.core import multi_profile_runner
    assert 'scanner.label = f"[{profile}] "' in inspect.getsource(multi_profile_runner)


# --------------------------------------------------------------------------
# 4. Global duplicates: the first requested region is kept, order unchanged
# --------------------------------------------------------------------------

def _finding(region, arn, check="aws-bedrock-010"):
    return Finding(check_id=check, service="Bedrock", resource_id="b", region=region, account_id="123456789012",
                   issue="shared", severity=Severity.HIGH, finding_type=FindingType.SECURITY, risk="r", arn=arn)


@pytest.mark.parametrize("arrival", [["ap-south-1", "us-east-1", "eu-west-1"],
                                     ["eu-west-1", "ap-south-1", "us-east-1"]])
def test_global_duplicate_keeps_the_first_requested_region(arrival):
    """Bug (lot 84): whichever duplicate finished first was kept."""
    from kosty.core.engine import _without_global_duplicates
    other = _finding("eu-west-1", "arn:aws:rds:eu-west-1:123456789012:db:x", "aws-rds-001")
    findings = [other] + [_finding(r, "arn:aws:s3:::b") for r in arrival]
    kept = _without_global_duplicates(findings, ["us-east-1", "eu-west-1", "ap-south-1"])
    assert [f.region for f in kept] == ["eu-west-1", "us-east-1"] and kept[0] is other
