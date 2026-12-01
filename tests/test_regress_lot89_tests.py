"""Regression tests for lot 89 (3.13.1, 22nd audit): behaviour-level tests for
lots 83-88 (mutants survived helper-only tests), demo data, isolation."""

import asyncio
import importlib
import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from kosty.core.models import Finding, FindingType, ScanResult, Severity

REPO = Path(__file__).resolve().parent.parent


def _finding(region, arn, issue="shared", check="aws-bedrock-010"):
    return Finding(check_id=check, service="Bedrock", resource_id="b", region=region, account_id="123456789012",
                   issue=issue, severity=Severity.HIGH, finding_type=FindingType.SECURITY, risk="r", arn=arn)


# --------------------------------------------------------------------------
# 1. Engine: run() and run_service() drop cross-region duplicates only
# --------------------------------------------------------------------------

@pytest.mark.parametrize("method", ["run", "run_service"])
def test_engine_entry_points_merge_cross_region_duplicates(method):
    from kosty.core.engine import ScanEngine
    bucket = "arn:aws:s3:::b"
    findings = [_finding("eu-west-1", bucket), _finding("us-east-1", bucket),
                _finding("us-east-1", bucket, issue="another issue")]
    engine = ScanEngine(max_workers=1)
    with patch.object(ScanEngine, "_run_over_regions", return_value=(findings, [])):
        result = getattr(engine, method)(MagicMock(), ["us-east-1", "eu-west-1"],
                                         **({"service": "Bedrock"} if method == "run_service" else {}))
    assert [(f.region, f.issue) for f in result.findings] == [("us-east-1", "shared"), ("us-east-1", "another issue")]


def test_different_issues_on_one_global_resource_are_kept():
    from kosty.core.engine import _without_global_duplicates
    bucket = "arn:aws:s3:::b"
    kept = _without_global_duplicates([_finding("eu-west-1", bucket, issue="A"), _finding("us-east-1", bucket, issue="B")],
                                      ["us-east-1", "eu-west-1"])
    assert sorted(f.issue for f in kept) == ["A", "B"]


# --------------------------------------------------------------------------
# 2. kosty audit: warning count, hint and banner from the real errors
# --------------------------------------------------------------------------

def test_single_account_scan_reports_checks_hint_and_banner(capsys):
    from kosty.core.engine_scanner import EngineScanner
    errors = ["aws-ec2-001 [us-east-1]: EndpointConnectionError: x (check continued; results may be incomplete)",
              "aws-ec2-001 [us-east-1]: ConnectTimeoutError: y (check continued; results may be incomplete)",
              "plugin loader: Integrity check failed: x.py"]
    scanner = EngineScanner(False, ["us-east-1"], 2, session=MagicMock(), load_plugins=False)
    scanner.label = "[prod] "
    with patch.object(scanner._engine, "run", return_value=ScanResult(errors=errors)), \
            patch("kosty.providers.aws.session_utils.get_account_id", return_value="123456789012"):
        asyncio.run(scanner._run_single_account_scan([]))
    captured = capsys.readouterr()
    assert "[prod] 1 check(s) could not complete or returned partial results (AWS could not be reached" in captured.err
    assert "⚠️  [prod] Comprehensive scan completed: 1 check(s) could not run" in captured.out
    assert "✅" not in captured.out


def test_per_service_count_is_per_check_not_per_message(capsys):
    from kosty.cli.utils import _output_findings, report_scan_errors
    errors = ["aws-ec2-001 [us-east-1]: ClientError: AccessDenied (check continued)",
              "aws-ec2-001 [us-east-1]: ClientError: Throttling (check continued)"]
    report_scan_errors(errors)
    _output_findings([], "ec2", "console", None, errors=errors)
    captured = capsys.readouterr()
    assert "1 check(s) could not complete" in captured.err and "(e.g. missing permissions)" in captured.err
    assert "1 check(s) could not run" in captured.out


# --------------------------------------------------------------------------
# 3. bedrock-002: budgets excluding Bedrock, at the check level
# --------------------------------------------------------------------------

@pytest.mark.parametrize("expression,flagged", [
    ({"Not": {"Dimensions": {"Key": "SERVICE", "Values": ["Amazon Bedrock"]}}}, True),
    ({"And": [{"Not": {"Dimensions": {"Key": "SERVICE", "Values": ["Amazon Bedrock"]}}},
              {"Dimensions": {"Key": "SERVICE", "Values": ["Amazon EC2"]}}]}, True),
    ({"Or": [{"Dimensions": {"Key": "SERVICE", "Values": ["Amazon Bedrock"]}}]}, False),
])
def test_bedrock_002_budget_filters(expression, flagged):
    from kosty.providers.aws.error_utils import collect_contained_errors
    mod = importlib.import_module("kosty.providers.aws.services.bedrock.check_no_budget_limits")
    budget = {"BudgetName": "monthly", "FilterExpression": expression}
    with patch.object(mod, "iter_items", return_value=iter([budget])), \
            patch.object(mod, "get_account_id", return_value="123456789012"):
        with collect_contained_errors("aws-bedrock-002", "us-east-1"):
            findings = mod.check_no_budget_limits(session=MagicMock(), region="us-east-1")
    assert bool(findings) is flagged


# --------------------------------------------------------------------------
# 4. bedrock-003: organization model_enforcement, at the reader level
# --------------------------------------------------------------------------

def test_organization_policy_with_model_enforcement_is_partial():
    from kosty.providers.aws.services.bedrock.check_no_guardrails import _organization_enforced_identifiers
    policy = {"bedrock": {"guardrail_inference": {"us-east-1": {
        "full": {"identifier": {"@@assign": "arn:aws:bedrock:us-east-1:1:guardrail/a:1"}},
        "part": {"identifier": {"@@assign": "arn:aws:bedrock:us-east-1:1:guardrail/b:1"},
                 "model_enforcement": {"included_models": {"@@assign": ["meta.llama3"]}}}}}}}
    session = MagicMock()
    session.client.return_value.describe_effective_policy.return_value = {
        "EffectivePolicy": {"PolicyContent": json.dumps(policy)}}
    identifiers, note, partial = _organization_enforced_identifiers(session, "123456789012", "us-east-1")
    assert identifiers == ["arn:aws:bedrock:us-east-1:1:guardrail/a:1"]
    assert partial == ["arn:aws:bedrock:us-east-1:1:guardrail/b:1"] and note is None


# --------------------------------------------------------------------------
# 5. cloudwatch-003: a metric read by a SELECT alarm is not reported
# --------------------------------------------------------------------------

def test_cloudwatch_003_keeps_metrics_of_insights_alarms():
    from kosty.providers.aws.error_utils import collect_contained_errors
    mod = importlib.import_module("kosty.providers.aws.services.cloudwatch.check_unused_custom_metrics")
    cw = MagicMock()

    def paginator(name):
        pages = {"describe_alarms": [{"MetricAlarms": [{"AlarmName": "a", "Metrics": [
                    {"Id": "q", "Expression": "SELECT MAX(Latency) FROM SCHEMA(MyApp, Service)"}]}]}],
                 "list_metrics": [{"Metrics": [
                     {"Namespace": "MyApp", "MetricName": "Latency", "Dimensions": [{"Name": "Service", "Value": "api"}]},
                     {"Namespace": "MyApp", "MetricName": "Errors", "Dimensions": []}]}]}[name]
        return MagicMock(paginate=MagicMock(return_value=pages))
    cw.get_paginator.side_effect = paginator
    session = MagicMock()
    session.client.return_value = cw
    with patch.object(mod, "get_account_id", return_value="123456789012"):
        with collect_contained_errors("aws-cloudwatch-003", "us-east-1"):
            findings = mod.check_unused_custom_metrics(session=session, region="us-east-1")
    assert [f.resource_id for f in findings] == ["MyApp/Errors"]


# --------------------------------------------------------------------------
# 6. IAM types written type*; listener rules on a second page
# --------------------------------------------------------------------------

@pytest.mark.parametrize("kind", ["instance-profile", "oidc-provider", "saml-provider", "mfa", "sms-mfa",
                                  "server-certificate", "role", "user", "group", "policy"])
def test_every_iam_type_star(kind):
    from kosty.providers.aws.services.iam._permissions import _iam_kind
    assert _iam_kind(f"{kind}*") == kind and _iam_kind(f"{kind}/*") == kind


def test_forwarding_rule_on_a_second_rules_page_is_clear_text():
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    elb = MagicMock()
    elb.describe_rules.side_effect = [
        {"Rules": [{"Actions": [{"Type": "redirect", "RedirectConfig": {"Protocol": "HTTPS"}}]}], "NextMarker": "m"},
        {"Rules": [{"Actions": [{"Type": "forward"}]}]}]
    listener = {"Protocol": "HTTP", "ListenerArn": "l",
                "DefaultActions": [{"Type": "redirect", "RedirectConfig": {"Protocol": "HTTPS"}}]}
    assert PublicExposureService._serves_in_clear(elb, listener) is True
    assert elb.describe_rules.call_args_list[1].kwargs == {"ListenerArn": "l", "Marker": "m"}


# --------------------------------------------------------------------------
# 7. sagemaker-001: a shadow variant at 0 instances is not counted
# --------------------------------------------------------------------------

@pytest.mark.parametrize("production,shadow,expected", [(0, 0, []), (1, 0, ["ml.m5.large"])])
def test_idle_endpoint_ignores_stopped_shadow_variants(production, shadow, expected):
    from kosty.providers.aws.error_utils import collect_contained_errors
    mod = importlib.import_module("kosty.providers.aws.services.sagemaker.check_idle_endpoints")
    sm = MagicMock()
    sm.describe_endpoint.return_value = {
        "EndpointName": "e", "EndpointConfigName": "c",
        "ProductionVariants": [{"VariantName": "main", "CurrentInstanceCount": production}],
        "ShadowProductionVariants": [{"VariantName": "shadow", "CurrentInstanceCount": shadow}]}
    sm.describe_endpoint_config.return_value = {
        "ProductionVariants": [{"VariantName": "main", "InstanceType": "ml.m5.large"}],
        "ShadowProductionVariants": [{"VariantName": "shadow", "InstanceType": "ml.g5.xlarge"}]}
    from datetime import datetime, timezone
    endpoint = {"EndpointName": "e", "EndpointArn": "arn:aws:sagemaker:us-east-1:1:endpoint/e",
                "CreationTime": datetime(2025, 1, 1, tzinfo=timezone.utc)}
    sm.get_paginator.return_value.paginate.return_value = [{"Endpoints": [endpoint]}]
    session = MagicMock()
    session.client.return_value = sm
    zeros = {("e", "main"): [0.0], ("e", "shadow"): [0.0]}
    with patch.object(mod, "get_account_id", return_value="123456789012"), \
            patch.object(mod, "metric_values", return_value=zeros):
        with collect_contained_errors("aws-sagemaker-001", "us-east-1"):
            findings = mod.check_idle_endpoints(session=session, region="us-east-1")
    assert [f.details["instance_types"] for f in findings] == ([expected] if expected else [])


# --------------------------------------------------------------------------
# 8. ARN guards; demo data equal to kosty's rules and severities
# --------------------------------------------------------------------------

@pytest.mark.parametrize("args", [("EC2", "i-1", "us-east-1", ""), ("EC2", "i-1", "global", "123456789012"),
                                  ("EC2", "", "us-east-1", "123456789012"), ("Unknown", "x", "us-east-1", "1")])
def test_exposure_arn_guards(args):
    from kosty.providers.aws.arn_utils import exposure_arn
    assert exposure_arn(*args) == ""


def _demo():
    spec = importlib.util.spec_from_file_location("demo_gen", REPO / "scripts" / "generate_demo_dashboard.py")
    demo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(demo)
    return demo


def test_demo_ec2_types_equal_kosty():
    import importlib.util  # noqa: F401
    from kosty.providers.aws.arn_utils import _EC2_TYPES
    assert _demo()._DEMO_EC2_TYPES == _EC2_TYPES


def test_demo_severities_are_ones_the_checks_emit():
    """Bug: 14 demo findings had a severity their check never emits
    (ec2-005 high vs CRITICAL, bedrock-007 medium vs INFO ...)."""
    import importlib.util  # noqa: F401
    import re
    sources = {p: p.read_text(encoding="utf-8") for p in (REPO / "kosty" / "providers" / "aws" / "services").rglob("*.py")}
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
            emitted = set()
            for text in sources.values():
                for match in re.finditer(r'check_id="%s"' % re.escape(item["check"]), text):
                    window = text[match.end():match.end() + 400]
                    emitted |= {s.lower() for s in re.findall(r"Severity\.([A-Z]+)", window)}
            if emitted and item["severity"] not in emitted:
                wrong.append((item["check"], item["severity"], sorted(emitted)))
    assert wrong == []
