"""Regression tests for lot 77 (3.13.1, 19th audit): cost findings."""

import pytest

from kosty.core.models import Finding, FindingType, Severity


# --------------------------------------------------------------------------
# 1. RDS prices (us-east-1 MySQL, AWS price list)
# --------------------------------------------------------------------------

@pytest.mark.parametrize("klass,hourly", [("db.m6g.large", 0.152), ("db.r6g.large", 0.215), ("db.r6i.large", 0.24),
                                          ("db.r6g.4xlarge", 1.72), ("db.t4g.xlarge", 0.258)])
def test_rds_prices(klass, hourly):
    """db.m6g / db.r6g / db.r6i were 4-7 % too high: rds-001 / rds-002 savings
    overstated ($1,331.52 instead of $1,254.14 for an idle db.r6g.4xlarge)."""
    from kosty.providers.aws.services._pricing import rds_monthly
    assert rds_monthly(klass) == pytest.approx(hourly * 730, rel=0.005)


# --------------------------------------------------------------------------
# 2. exclude.arns matches S3 and EC2 findings
# --------------------------------------------------------------------------

@pytest.mark.parametrize("service,resource,region,expected", [
    ("S3", "prod-logs", "us-east-1", "arn:aws:s3:::prod-logs"),
    ("EC2", "i-0abc", "eu-west-1", "arn:aws:ec2:eu-west-1:123456789012:instance/i-0abc"),
    ("EBS", "vol-1", "cn-north-1", "arn:aws-cn:ec2:cn-north-1:123456789012:volume/vol-1"),
])
def test_findings_get_a_derived_arn(service, resource, region, expected):
    """Bug: S3 / EC2 checks set no arn: the documented exclude.arns
    ("arn:aws:s3:::prod-*") never matched."""
    from kosty.providers.aws.arn_utils import derived_arn
    finding = Finding(check_id="x", service=service, resource_id=resource, region=region, account_id="123456789012",
                      issue="i", severity=Severity.LOW, finding_type=FindingType.COST, risk="r")
    assert derived_arn(finding) == expected


def test_engine_fills_the_arn_so_exclusions_match():
    from unittest.mock import MagicMock, patch
    from kosty.core.engine import ScanEngine
    finding = Finding(check_id="aws-s3-001", service="S3", resource_id="prod-logs", region="us-east-1",
                      account_id="123456789012", issue="i", severity=Severity.LOW, finding_type=FindingType.COST, risk="r")
    engine = ScanEngine(max_workers=1)
    with patch.object(ScanEngine, "_execute_check", return_value=([finding], [])):
        findings, _contained, _elapsed = engine._timed_check({"metadata": MagicMock()}, MagicMock(), "us-east-1")
    assert findings[0].arn == "arn:aws:s3:::prod-logs"


# --------------------------------------------------------------------------
# 3. bedrock-011 knows the premium families, whatever the version
# --------------------------------------------------------------------------

@pytest.mark.parametrize("model,premium", [
    ("anthropic.claude-opus-5", True), ("global.anthropic.claude-opus-5", True),
    ("anthropic.claude-sonnet-5-5", True), ("anthropic.claude-3-7-sonnet-20250219-v1:0", True),
    ("anthropic.claude-haiku-5-5", False), ("amazon.titan-embed-text-v2:0", False),
])
def test_premium_model_by_family(model, premium):
    from kosty.providers.aws.services.bedrock.check_premium_model_sizing import premium_model
    assert premium_model(model) is premium


def test_bedrock_011_no_longer_recommends_titan_lite():
    import inspect
    from kosty.providers.aws.services.bedrock import check_premium_model_sizing
    source = inspect.getsource(check_premium_model_sizing)
    assert "Titan Lite" not in source and "30% savings" not in source


# --------------------------------------------------------------------------
# 4. Size ladders: m8azn, 9th-gen Graviton, x8i; metal units
# --------------------------------------------------------------------------

@pytest.mark.parametrize("instance_type,target", [
    ("m8azn.24xlarge", "m8azn.12xlarge"), ("m8azn.3xlarge", "m8azn.xlarge"), ("m8azn.large", "m8azn.medium"),
    ("m9g.48xlarge", "m9g.24xlarge"), ("r9gd.48xlarge", "r9gd.24xlarge"), ("x8i.96xlarge", "x8i.64xlarge"),
    ("m5dn.metal", "m5dn.16xlarge"), ("x2iezn.metal", "x2iezn.8xlarge"),
])
def test_ladders(instance_type, target):
    from kosty.providers.aws.services._pricing import next_smaller_size
    assert next_smaller_size(instance_type) == target
