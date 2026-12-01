"""Regression tests for lot 78 (3.13.1, 19th audit): core findings."""

from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from kosty.core.models import ScanResult


def _cli(tmp_path, monkeypatch, args, config="default:\n  regions: [us-east-1]\n"):
    from kosty.cli import cli
    monkeypatch.chdir(tmp_path)
    (tmp_path / "kosty.yaml").write_text(config)
    return CliRunner().invoke(cli, ["--config-file", "kosty.yaml"] + args)


# --------------------------------------------------------------------------
# 1. --profiles with an empty --regions / group --region exits 2
# --------------------------------------------------------------------------

@pytest.mark.parametrize("args", [["audit", "--profiles", "--regions", ""], ["--region", "", "audit", "--profiles"]])
def test_profiles_with_empty_regions_is_a_usage_error(tmp_path, monkeypatch, args):
    """Bug (lot 74, incomplete): the up-front check dropped empty values: every
    profile failed instead ("--regions is empty"), exit 1."""
    result = _cli(tmp_path, monkeypatch, args, config="profiles:\n  a: {}\n  b: {}\n")
    assert result.exit_code == 2 and "empty" in result.output


# --------------------------------------------------------------------------
# 2. ai audit --organization: accounts named once, abort explained once
# --------------------------------------------------------------------------

def _ai(tmp_path, monkeypatch, errors):
    from kosty.providers.aws import session_utils
    session = MagicMock()
    session.get_credentials.return_value = object()
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=session), \
            patch.object(session_utils, "rejected_credentials", return_value=""), \
            patch("kosty.cli.ai_commands._run_scan", side_effect=lambda *a, **k: ScanResult(errors=list(errors))):
        return _cli(tmp_path, monkeypatch, ["ai", "audit", "--organization", "--output", "console"])


def test_ai_audit_accounts_not_scanned(tmp_path, monkeypatch):
    errors = [f"{a}: account not scanned: ClientError: AccessDenied" for a in ("111111111111", "222222222222")]
    result = _ai(tmp_path, monkeypatch, errors)
    assert result.output.count("✗ 111111111111: account not scanned") == 1
    assert "check(s) could not complete" not in result.output


def test_ai_audit_organization_abort_is_not_repeated(tmp_path, monkeypatch):
    result = _ai(tmp_path, monkeypatch, ["organization: access validation failed: ClientError: AccessDenied"])
    assert "❌ organization: access validation failed" not in result.output


# --------------------------------------------------------------------------
# 3. audit --organization: refused accounts are not counted as checks
# --------------------------------------------------------------------------

def test_comprehensive_scan_counts_failed_checks_only():
    """6 refused accounts printed "6 check(s) could not complete" under the six
    "✗ <account>" lines."""
    from kosty.core.engine_scanner import _failed_check_count
    errors = [f"{a}: account not scanned: AccessDenied" for a in ("111111111111", "222222222222")]
    assert _failed_check_count(errors) == 0
    assert _failed_check_count(errors + ["111111111111: aws-ec2-001 [us-east-1]: Throttling"]) == 1


# --------------------------------------------------------------------------
# 4. Credentials reasons on one line; aws_profile failure quiet under --profiles
# --------------------------------------------------------------------------

def test_multi_line_reason_is_one_line():
    from kosty.providers.aws.session_utils import describe_credentials_error
    _kind, message = describe_credentials_error(RuntimeError("vault: token expired\nrun: vault login\n"))
    assert "\n" not in message and "token expired run: vault login" in message


def test_profiles_missing_aws_profile_prints_no_block(tmp_path, monkeypatch):
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    result = _cli(tmp_path, monkeypatch, ["audit", "--profiles"],
                  config="profiles:\n  a:\n    aws_profile: nosuch\n    regions: [us-east-1]\n")
    assert result.exit_code == 3
    assert "Make sure 'nosuch' exists" not in result.output and "✗ Failed" in result.output


def test_single_run_missing_aws_profile_keeps_its_block(tmp_path, monkeypatch):
    result = _cli(tmp_path, monkeypatch, ["ec2", "audit"],
                  config="default:\n  aws_profile: nosuch\n  regions: [us-east-1]\n")
    assert result.exit_code == 3 and "Make sure 'nosuch' exists" in result.output


# --------------------------------------------------------------------------
# 5. regions: [] in kosty.yaml is a configuration error
# --------------------------------------------------------------------------

def test_empty_regions_list_in_kosty_yaml_is_an_error(tmp_path, monkeypatch):
    result = _cli(tmp_path, monkeypatch, ["ec2", "audit"], config="default:\n  regions: []\n")
    assert result.exit_code == 1 and "'regions' is empty" in result.output


# --------------------------------------------------------------------------
# 6. Organization listing failure explained once
# --------------------------------------------------------------------------

def test_listing_failure_is_not_echoed_again(capsys):
    from kosty.cli.utils import report_scan_errors
    report_scan_errors(["organization: no account to scan: AccessDeniedException: denied"])
    assert "no account to scan" not in capsys.readouterr().err


def test_every_account_excluded_is_explained(capsys):
    from kosty.cli.utils import report_scan_errors
    report_scan_errors(["organization: no account to scan"])
    assert "every account excluded" in capsys.readouterr().err


def test_cli_reference_lists_the_new_exit_2_cases():
    import os
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, "docs", "CLI_REFERENCE.md"), encoding="utf-8") as fh:
        text = fh.read()
    assert "empty `--region` / `--regions`" in text and "`--profile` with `--profiles`" in text
