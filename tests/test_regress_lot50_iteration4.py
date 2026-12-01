"""Regression tests for lot 50 (3.13.1, iteration 4): findings of the 10th audit."""

from datetime import datetime, timedelta, timezone

import botocore.session
import pytest

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS, stub_metric_data
from tests.test_regress_lot20_security_high import _managed, _role
from tests.test_regress_lot25_iam import _snapshot
from tests.test_regress_lot43_security import _clean, _iam_018

OLD = datetime.now(timezone.utc) - timedelta(days=400)


def _allow(*actions, resource="*"):
    return {"Effect": "Allow", "Action": list(actions), "Resource": resource}


def _deny(*actions, resource="*"):
    return {"Effect": "Deny", "Action": list(actions), "Resource": resource}


# --------------------------------------------------------------------------
# 1. A boundary's Deny on this account's ARNs applies
# --------------------------------------------------------------------------

def test_boundary_deny_on_this_account_roles_applies():
    """Bug: the boundary was built without the account: a Deny on
    arn:aws:iam::<this account>:role/* was read as another account's roles."""
    allow = _allow("iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction", "sts:AssumeRole")
    boundary = _managed("b", _allow("*"), _deny("iam:PassRole", "sts:AssumeRole",
                                               resource=f"arn:aws:iam::{ACCOUNT_ID}:role/*"))
    # 3.13.1 (lot 91): AssumeRole into other accounts' roles stays allowed
    assert _iam_018(_role("r", allow, boundary=boundary["Arn"]), [boundary]) == ["Role can escalate via AssumeRoleWildcard"]


def test_boundary_deny_iam_on_this_account_is_not_full_admin():
    boundary = _managed("b", _allow("*"), _deny("iam:*", resource=f"arn:aws:iam::{ACCOUNT_ID}:*"))
    issues = _iam_018(_role("r", _allow("*"), boundary=boundary["Arn"]), [boundary])
    assert "Role has full administrator access (every escalation path)" not in issues


def test_boundary_deny_bedrock_on_this_account_applies_to_bedrock_004():
    from kosty.providers.aws.services.bedrock.check_shadow_ai import check_shadow_ai
    boundary = _managed("bb", _allow("*"), _deny("bedrock:*", resource=f"arn:aws:bedrock:*:{ACCOUNT_ID}:*"))
    aws = _snapshot(roles=[_role("ai", _allow("bedrock:InvokeModel"), boundary=boundary["Arn"])],
                    policies=[boundary])
    with aws:
        assert _clean(lambda: check_shadow_ai(session=aws.session, region=aws.region)) == []


# --------------------------------------------------------------------------
# 2. Regional NAT gateways (billed per AZ, never "same AZ")
# --------------------------------------------------------------------------

def _regional(name, zones="abc"):
    return {"NatGatewayId": name, "VpcId": "vpc-1", "State": "available", "ConnectivityType": "public",
            "AvailabilityMode": "regional", "CreateTime": OLD,
            "NatGatewayAddresses": [{"AllocationId": f"eipalloc-{name}{z}", "PublicIp": f"1.2.3.{i}",
                                     "AvailabilityZone": f"us-east-1{z}"} for i, z in enumerate(zones)]}


def test_idle_regional_nat_gateway_is_priced_per_az():
    """Bug: an idle regional NAT gateway configured in 3 AZs was priced $32.85,
    AWS bills each AZ (3 x $32.85)."""
    from kosty.providers.aws.services.nat.check_unused_nat_gateways import check_unused_nat_gateways
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_nat_gateways", {"NatGateways": [_regional("nat-r")]})
    # Regional gateways publish per AZ (lot 53), series listed first (lot 56).
    from tests.test_regress_lot53_nat_security import _list_series, _per_az
    cw = aws.stub("cloudwatch")
    _list_series(cw, "abc")
    stub_metric_data(cw, _per_az(), [[], [], []], 86400, "Sum")
    with aws:
        with collect_contained_errors("t", "us-east-1") as errors:
            [finding] = check_unused_nat_gateways(session=aws.session, region=aws.region)
    assert errors.messages == [] and finding.monthly_savings == pytest.approx(98.55)


def test_regional_nat_gateways_are_not_in_the_same_az():
    """Bug: regional gateways have no SubnetId: two of them in a VPC were grouped
    as "2 NAT Gateways in the same AZ"."""
    from kosty.providers.aws.services.nat.check_redundant_nat_gateways import check_redundant_nat_gateways
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_nat_gateways", {"NatGateways": [_regional("nat-1"), _regional("nat-2")]})
    aws.stub("cloudwatch")
    with aws:
        with collect_contained_errors("t", "us-east-1") as errors:
            assert check_redundant_nat_gateways(session=aws.session, region=aws.region) == []
    assert errors.messages == []


# --------------------------------------------------------------------------
# 3. SageMaker variants with InstancePools
# --------------------------------------------------------------------------

def test_instance_pool_types_are_read():
    """Bug: a variant with InstancePools has no InstanceType: sagemaker-001 said
    "unknown" for an idle GPU endpoint and sagemaker-008 missed it."""
    if "InstancePools" not in botocore.session.get_session().get_service_model("sagemaker") \
            .shape_for("ProductionVariant").members:
        pytest.skip("botocore too old for InstancePools")
    from kosty.providers.aws.services.sagemaker._endpoints import endpoint_instance_types
    aws = StubbedAWS()
    aws.stub("sagemaker").add_response("describe_endpoint_config", {
        "EndpointConfigName": "cfg", "EndpointConfigArn": "arn:aws:sagemaker:us-east-1:123456789012:endpoint-config/cfg",
        "CreationTime": OLD, "ProductionVariants": [{
            "VariantName": "AllTraffic", "ModelName": "m", "InitialInstanceCount": 1,
            "InstancePools": [{"InstanceType": "ml.g5.12xlarge", "Priority": 1},
                              {"InstanceType": "ml.g6.12xlarge", "Priority": 2}]}]},
        {"EndpointConfigName": "cfg"})
    with aws:
        assert endpoint_instance_types(aws.client("sagemaker"), {"EndpointConfigName": "cfg"}) == \
            ["ml.g5.12xlarge", "ml.g6.12xlarge"]


# --------------------------------------------------------------------------
# 4. 8th-generation families without 32xlarge
# --------------------------------------------------------------------------

@pytest.mark.parametrize("family", ["c8a", "m8a", "r8a", "i8g", "i7i", "x8g", "r8gd"])
def test_eighth_generation_48xlarge_downsizes_to_24xlarge(family):
    from kosty.providers.aws.services._pricing import next_smaller_size
    assert next_smaller_size(f"{family}.48xlarge") == f"{family}.24xlarge"
