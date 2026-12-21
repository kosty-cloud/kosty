"""Regression tests for lot 92 (3.13.1, 23rd audit): behaviour-level tests for
the lot 86-91 fixes whose mutants survived, messages, demo data, isolation."""

import asyncio
import importlib
import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from kosty.core.models import Finding, FindingType, ScanResult, Severity

REPO = Path(__file__).resolve().parent.parent


# --------------------------------------------------------------------------
# 1. The engine hands every check the scanned regions (bedrock-007)
# --------------------------------------------------------------------------

def test_engine_passes_scan_regions_to_checks():
    from kosty.core.engine import ScanEngine
    seen = {}

    def tasks(self, task_list, session, **kwargs):
        seen.update(kwargs)
        return [], []
    check = {"metadata": MagicMock(region_scope="regional")}
    with patch.object(ScanEngine, "_run_tasks", tasks):
        ScanEngine(max_workers=1)._run_over_regions([check], MagicMock(), ["us-east-1", "eu-west-1"], label="t")
    assert seen["scan_regions"] == ("us-east-1", "eu-west-1") and seen["primary_region"] == "us-east-1"


# --------------------------------------------------------------------------
# 2. Organization per-service scans: loader errors named; only-loader errors
# --------------------------------------------------------------------------

def test_organization_per_service_names_loader_errors():
    from unittest.mock import AsyncMock
    from kosty.core.engine_scanner import EngineScanner
    scanner = EngineScanner(True, ["us-east-1"], 2, session=MagicMock(), load_plugins=False)
    scanner._engine._loader._errors.append("Integrity check failed: check_old_ami.py")
    with patch.object(EngineScanner, "_validate_organization_access", new=AsyncMock(return_value=True)), \
            patch.object(EngineScanner, "_list_org_accounts", new=AsyncMock(return_value=["111111111111"])), \
            patch.object(EngineScanner, "_assume_role", new=AsyncMock(return_value=MagicMock())), \
            patch.object(scanner._engine, "run_service", return_value=ScanResult()):
        result = asyncio.run(scanner.run_service_across_organization("EC2"))
    assert "plugin loader: Integrity check failed: check_old_ami.py" in result.errors
    assert "Integrity check failed: check_old_ami.py" not in result.errors


def test_single_account_scan_with_only_loader_errors_prints_no_zero_count(capsys):
    from kosty.core.engine_scanner import EngineScanner
    scanner = EngineScanner(False, ["us-east-1"], 2, session=MagicMock(), load_plugins=False)
    with patch.object(scanner._engine, "run", return_value=ScanResult(errors=["plugin loader: Integrity x"])), \
            patch("kosty.providers.aws.session_utils.get_account_id", return_value="123456789012"):
        asyncio.run(scanner._run_single_account_scan([]))
    captured = capsys.readouterr()
    assert "0 check(s)" not in captured.err and "1 plugin loader error(s)" in captured.out


# --------------------------------------------------------------------------
# 3. bedrock-007: dated model ids; bedrock-003 string exclusions
# --------------------------------------------------------------------------

@pytest.mark.parametrize("model_id,expected", [
    ("anthropic.claude-opus-4-20250514-v1:0", False), ("anthropic.claude-sonnet-4-20250514-v1:0", False),
    ("anthropic.claude-haiku-4-5-20251001-v1:0", True),
])
def test_dated_model_ids_are_not_minor_versions(model_id, expected):
    from kosty.providers.aws.services.bedrock.check_no_prompt_caching import supports_prompt_caching
    assert supports_prompt_caching({"modelId": model_id}) is expected


@pytest.mark.parametrize("excluded,covers", [("amazon.titan-embed-text-v2:0", True), ("anthropic.claude-opus-5", False)])
def test_excluded_models_as_a_string(excluded, covers):
    from kosty.providers.aws.services.bedrock.check_no_guardrails import _covers_all
    assert _covers_all({"includedModels": ["ALL"], "excludedModels": excluded}) is covers


# --------------------------------------------------------------------------
# 4. _has_endpoint: errors keep the endpoint; GovCloud found in its partition
# --------------------------------------------------------------------------

def test_has_endpoint_on_errors_and_in_govcloud():
    from kosty.providers.aws.services.bedrock._usage import _has_endpoint
    broken = MagicMock()
    broken.get_available_partitions.side_effect = RuntimeError("no endpoint data")
    assert _has_endpoint(broken, "us-east-1", "bedrock") is True
    session = MagicMock()
    session.get_available_partitions.return_value = ["aws", "aws-us-gov"]
    session.get_available_regions.side_effect = lambda service, partition_name: (
        ["us-gov-west-1"] if partition_name == "aws-us-gov" else ["us-east-1"])
    assert _has_endpoint(session, "us-gov-west-1", "bedrock") is True


# --------------------------------------------------------------------------
# 5. bedrock-011 / 012 skip regions without Bedrock use
# --------------------------------------------------------------------------

@pytest.mark.parametrize("module,function", [("check_premium_model_sizing", "check_premium_model_for_simple_tasks"),
                                             ("check_batch_eligible", "check_on_demand_batch_eligible")])
def test_deep_bedrock_checks_skip_unused_regions(module, function):
    from kosty.providers.aws.services.bedrock import _usage
    check = getattr(importlib.import_module(f"kosty.providers.aws.services.bedrock.{module}"), function)
    session = MagicMock()
    with patch.object(_usage, "bedrock_used", return_value=False):
        assert check(session=session, region="ap-east-1", deep=True) == []
    session.client.assert_not_called()


# --------------------------------------------------------------------------
# 6. Public exposure: CloudFront / ECR Public ARNs from the API (behaviour)
# --------------------------------------------------------------------------

def test_cloudfront_finding_carries_the_api_arn():
    from kosty.providers.aws.error_utils import collect_contained_errors
    from kosty.providers.aws.services.public_exposure import service as pe
    arn = "arn:aws-cn:cloudfront::123456789012:distribution/E1"
    dist = {"Id": "E1", "ARN": arn, "DomainName": "d.cloudfront.cn", "Enabled": True,
            "DefaultCacheBehavior": {"ViewerProtocolPolicy": "https-only"}, "WebACLId": ""}
    with patch.object(pe, "iter_pages", return_value=iter([{"DistributionList": {"Items": [dist]}}])), \
            patch.object(pe, "get_account_id", return_value="123456789012"):
        with collect_contained_errors("t", "cn-north-1"):
            [item] = pe.PublicExposureService()._check_cloudfront(MagicMock(), "cn-north-1", "cn-north-1")
    assert item["Details"]["ARN"] == arn


# --------------------------------------------------------------------------
# 7. Allow * NotResource own-account IAM is not an administrator
# --------------------------------------------------------------------------

def test_not_resource_own_account_iam_is_not_admin():
    from tests.test_regress_lot20_security_high import _role
    from tests.test_regress_lot43_security import _iam_018
    issues = _iam_018(_role("r", {"Effect": "Allow", "Action": "*", "NotResource": "arn:aws:iam::123456789012:*"}))
    assert "Role has full administrator access (every escalation path)" not in issues


# --------------------------------------------------------------------------
# 8. Profiles: an incomplete scan is not a clean "Completed"
# --------------------------------------------------------------------------

def test_profile_completion_line_says_incomplete():
    import inspect
    from kosty.core import multi_profile_runner
    source = inspect.getsource(multi_profile_runner)
    assert '(incomplete: see the warnings above)' in source


# --------------------------------------------------------------------------
# 9. Demo data: no savings on checks that never compute one
# --------------------------------------------------------------------------

def test_demo_savings_only_on_checks_that_compute_them():
    """Bug: the demo carried savings on checks that never compute one
    (bedrock-002 / 007, ebs-007, then ec2-004 and sagemaker-001: lot 95):
    the allowed checks are derived from the check sources, not listed."""
    sources = {p: p.read_text(encoding="utf-8")
               for p in (REPO / "kosty" / "providers" / "aws" / "services").rglob("check_*.py")}
    wrong = []
    for name in ("demo_full_audit.json", "demo_ai_audit.json"):
        data = json.loads((REPO / "dashboard" / name).read_text(encoding="utf-8"))
        items = []

        def walk(node):
            if isinstance(node, dict):
                if "check" in node and "severity" in node:
                    items.append(node)
                else:
                    for value in node.values():
                        walk(value)
            elif isinstance(node, list):
                for value in node:
                    walk(value)
        walk(data)
        for item in items:
            if not item.get("monthly_savings"):
                continue
            text = next((t for t in sources.values() if f'check_id="{item["check"]}"' in t), "")
            if "monthly_savings" not in text:
                wrong.append((name, item["check"]))
    assert wrong == []


# --------------------------------------------------------------------------
# 10. Isolation: AWS_CREDENTIAL_EXPIRATION cleared
# --------------------------------------------------------------------------

def test_credential_expiration_is_cleared():
    import os
    assert "AWS_CREDENTIAL_EXPIRATION" not in os.environ


# --------------------------------------------------------------------------
# 11. kosty audit --organization names loader errors; duplicates keep ids
# --------------------------------------------------------------------------

def test_organization_scan_names_loader_errors(capsys):
    from unittest.mock import AsyncMock
    from kosty.core.engine_scanner import EngineScanner
    scanner = EngineScanner(True, ["us-east-1"], 2, session=MagicMock(), load_plugins=False)
    scanner._engine._loader._errors.append("Integrity check failed: check_old_ami.py")
    with patch.object(EngineScanner, "_list_org_accounts", new=AsyncMock(return_value=["111111111111"])), \
            patch.object(EngineScanner, "_assume_role", new=AsyncMock(return_value=MagicMock())), \
            patch.object(scanner._engine, "run", return_value=ScanResult()):
        asyncio.run(scanner._run_organization_scan([]))
    assert "plugin loader: Integrity check failed: check_old_ami.py" in scanner.errors
    assert "check(s) could not complete" not in capsys.readouterr().err


def test_cross_region_copies_of_different_resources_both_stay():
    from kosty.core.engine import _without_global_duplicates

    def finding(region, resource):
        return Finding(check_id="aws-x-001", service="X", resource_id=resource, region=region, account_id="1",
                       issue="same", severity=Severity.LOW, finding_type=FindingType.SECURITY, risk="r",
                       arn="arn:aws:s3:::shared")
    kept = _without_global_duplicates([finding("us-east-1", "a"), finding("eu-west-1", "b")], ["us-east-1", "eu-west-1"])
    assert sorted(f.resource_id for f in kept) == ["a", "b"]
