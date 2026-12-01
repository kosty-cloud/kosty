"""Offline tests: per-service commands honor --organization.

The organization helpers (access validation, account listing, AssumeRole) are
patched on EngineScanner, so no Organizations/STS call is made. A stub check
reports the account of the session it receives, which shows whether the scan
ran once per member account.
"""

from unittest.mock import AsyncMock, MagicMock, patch

from click.testing import CliRunner

from kosty.core.engine_scanner import EngineScanner
from kosty.core.models import CheckMetadata, Finding, FindingType, Severity

ACCOUNTS = ["111111111111", "222222222222"]


def _register(registry, check_id, service):
    def check(session, region, **kwargs):
        return [Finding(check_id=check_id, service=service, resource_id="r-1", region=region,
                        account_id=session.scanned_account, issue="stub",
                        severity=Severity.LOW, finding_type=FindingType.COST)]

    registry._checks[check_id] = {
        'metadata': CheckMetadata(check_id=check_id, service=service, provider="aws",
                                  finding_type=FindingType.COST),
        'func': check,
    }


def _assumed_session(_base, account_id):
    session = MagicMock()
    session.scanned_account = account_id
    return session


def _invoke(args, tmp_path, config_text="default: {}\n"):
    from kosty.cli import cli

    config = tmp_path / "kosty.yaml"
    config.write_text(config_text)
    base = MagicMock()
    base.scanned_account = "000000000000"
    captured = {}

    def _capture(findings, *a, **kw):
        captured["findings"] = findings

    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=base), \
            patch.object(EngineScanner, "_load_plugins"), \
            patch("kosty.cli.utils._ensure_plugins_loaded", return_value=[]), \
            patch("kosty.cli.ai_commands._ensure_plugins_loaded", return_value=[]), \
            patch.object(EngineScanner, "_validate_organization_access",
                         AsyncMock(return_value=True)), \
            patch.object(EngineScanner, "_list_org_accounts", AsyncMock(return_value=ACCOUNTS)), \
            patch.object(EngineScanner, "_assume_role", AsyncMock(side_effect=_assumed_session)), \
            patch("kosty.cli.utils._output_findings", side_effect=_capture):
        outcome = CliRunner().invoke(cli, ["--config-file", str(config)] + args)
    return outcome, captured


def test_service_command_scans_every_member_account(clean_registry, tmp_path):
    """`kosty ec2 audit --organization` runs the EC2 checks in each member account."""
    _register(clean_registry, "aws-ec2-900", "EC2")

    outcome, captured = _invoke(["ec2", "audit", "--organization"], tmp_path)

    assert outcome.exit_code == 0, outcome.output
    assert sorted(f.account_id for f in captured["findings"]) == ACCOUNTS


def test_service_command_honors_account_exclusions(clean_registry, tmp_path):
    """Accounts excluded in kosty.yaml are not scanned in organization mode."""
    _register(clean_registry, "aws-ec2-900", "EC2")
    config = "default: {}\nexclude:\n  accounts:\n    - '222222222222'\n"

    outcome, captured = _invoke(["ec2", "audit", "--organization"], tmp_path, config)

    assert outcome.exit_code == 0, outcome.output
    assert [f.account_id for f in captured["findings"]] == ["111111111111"]


def test_service_command_without_organization_scans_current_account(clean_registry, tmp_path):
    """Without --organization the command scans only the current session's account."""
    _register(clean_registry, "aws-ec2-900", "EC2")

    outcome, captured = _invoke(["ec2", "audit"], tmp_path)

    assert outcome.exit_code == 0, outcome.output
    assert [f.account_id for f in captured["findings"]] == ["000000000000"]


def test_ai_audit_scans_every_member_account(clean_registry, tmp_path):
    """`kosty ai audit --organization` runs Bedrock and SageMaker checks per account."""
    _register(clean_registry, "aws-bedrock-900", "Bedrock")
    _register(clean_registry, "aws-sagemaker-900", "SageMaker")

    outcome, _ = _invoke(["ai", "audit", "--organization"], tmp_path)

    assert outcome.exit_code == 0, outcome.output
    assert "Bedrock Audit: 2 issues" in outcome.output
    assert "SageMaker Audit: 2 issues" in outcome.output
