"""Regression tests for lot 118 (3.13.1, 30th audit): kosty ai per-service
counts after exclude.arns; documentation of the minimum IAM policy."""

import json
import re
from pathlib import Path
from unittest.mock import MagicMock, patch

from kosty.core.models import Finding, FindingType, ScanResult, Severity
from tests.test_regress_lot78_core import _cli

ROOT = Path(__file__).resolve().parent.parent


def _finding(service, resource, arn):
    return Finding(check_id=f"aws-{service.lower()}-001", service=service, resource_id=resource, region="us-east-1",
                   account_id="123456789012", issue="x", severity=Severity.HIGH, finding_type=FindingType.COST,
                   risk="r", arn=arn)


def test_ai_per_service_counts_honour_exclude_arns(tmp_path, monkeypatch):
    """Bug: "SageMaker Audit: 2 issues" was printed before exclude.arns
    removed one; the total said 1."""
    from kosty.providers.aws import session_utils
    results = {"SageMaker": [_finding("SageMaker", "nb-1", "arn:aws:sagemaker:us-east-1:123456789012:notebook-instance/nb-1"),
                             _finding("SageMaker", "nb-2", "arn:aws:sagemaker:us-east-1:123456789012:notebook-instance/nb-2")],
               "Bedrock": [_finding("Bedrock", "account", None)]}   # no ARN: never excluded, never an error

    def scan(*args, **kwargs):
        return ScanResult(findings=list(results.get(kwargs.get("service"), [])))
    session = MagicMock()
    session.get_credentials.return_value = object()
    config = ('default:\n  regions: [us-east-1]\nexclude:\n  arns:\n'
              '    - "arn:aws:sagemaker:us-east-1:123456789012:notebook-instance/nb-1"\n')
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=session), \
            patch.object(session_utils, "rejected_credentials", return_value=""), \
            patch("kosty.cli.ai_commands._run_scan", side_effect=scan):
        result = _cli(tmp_path, monkeypatch, ["ai", "audit", "--output", "console"], config=config)
    assert result.exit_code == 0, result.output
    assert "SageMaker Audit: 1 issues" in result.output and "Bedrock Audit: 1 issues" in result.output
    assert "SageMaker Audit: 2 issues" not in result.output
    assert "AI Audit Total: 2 issues" in result.output   # the excluded finding stays out of the total


def test_minimum_policy_grants_no_uncalled_permission():
    text = (ROOT / "docs" / "DOCUMENTATION.md").read_text(encoding="utf-8")
    for permission in ("secretsmanager:Describe*", "acm:Describe*", "organizations:DescribeOrganization"):
        assert f'"{permission}"' not in text


def test_rds_001_description_mentions_connections():
    from kosty.core.registry import registry
    from tests.conftest import _services_dir
    from kosty.core.loader import PluginLoader
    PluginLoader().load_directory(_services_dir())
    assert "no connection" in registry.get_check("aws-rds-001")["metadata"].description
