"""Regression tests for lot 80 (3.13.1, 20th audit): security and cost findings."""

import pytest

from kosty.core.models import Finding, FindingType, Severity
from tests.test_regress_lot20_security_high import _role
from tests.test_regress_lot43_security import _iam_018

OTHER = "999999999999"


# --------------------------------------------------------------------------
# 1. AssumeRole into another account's roles (lot 76 regression)
# --------------------------------------------------------------------------

@pytest.mark.parametrize("statements", [
    [{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": f"arn:aws:iam::{OTHER}:*"}],
    [{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*"},
     {"Effect": "Deny", "Action": "*", "NotResource": f"arn:aws:iam::{OTHER}:role/*"}],
])
def test_assume_role_into_another_accounts_roles_is_reported(statements):
    """Bug (lot 76): only names starting with "role" kept sts for another account,
    and a Deny NotResource on its roles removed AssumeRole everywhere."""
    assert "Role can escalate via AssumeRoleWildcard" in _iam_018(_role("r", *statements))


def test_deny_not_resource_roles_still_denies_iam():
    issues = _iam_018(_role("r", {"Effect": "Allow", "Action": "*", "Resource": "*"},
                           {"Effect": "Deny", "Action": "*", "NotResource": f"arn:aws:iam::{OTHER}:role/*"}))
    assert "Role has full administrator access (every escalation path)" not in issues
    assert "Role can escalate via AssumeRoleWildcard" in issues


# --------------------------------------------------------------------------
# 2. iam-009: queue / topic name prefixes are not resource types
# --------------------------------------------------------------------------

@pytest.mark.parametrize("action,resource,level", [
    ("sqs:SendMessage", "arn:aws:sqs:us-east-1:123456789012:orders-*", None),
    ("sns:Publish", "arn:aws:sns:us-east-1:123456789012:alerts*", None),
    ("sqs:*", "arn:aws:sqs:*:123456789012:app*", "medium"),
    ("ssm:GetParameter", "arn:aws:ssm:*:*:parameter*", "high"),
])
def test_iam_009_name_prefixes_are_not_types(action, resource, level):
    """Bug (lot 76): orders-* / alerts* were read as "every resource": false HIGH."""
    from kosty.providers.aws.services.iam.check_wildcard_policies import _wildcard_finding
    assert _wildcard_finding({"Statement": [{"Effect": "Allow", "Action": action, "Resource": resource}]})[0] == level


# --------------------------------------------------------------------------
# 3. Derived ARNs: no bucket ARN for account findings; snapshot / image / vpc
# --------------------------------------------------------------------------

def _finding(service, resource, region="us-east-1"):
    return Finding(check_id="x", service=service, resource_id=resource, region=region, account_id="123456789012",
                   issue="i", severity=Severity.LOW, finding_type=FindingType.SECURITY, risk="r")


@pytest.mark.parametrize("service,resource,expected", [
    ("S3", "account-public-access-block", ""),
    ("Snapshots", "snap-0abc", "arn:aws:ec2:us-east-1::snapshot/snap-0abc"),
    ("EC2", "ami-0abc", "arn:aws:ec2:us-east-1::image/ami-0abc"),
    ("VPC", "sg-0abc", "arn:aws:ec2:us-east-1:123456789012:security-group/sg-0abc"),
])
def test_derived_arns(service, resource, expected):
    """Bug (lot 77): s3-013's account finding became a bucket (hidden by the
    documented arn:aws:s3:::*); snapshot / image ARNs have no account field;
    vpc findings got none."""
    from kosty.providers.aws.arn_utils import derived_arn
    assert derived_arn(_finding(service, resource)) == expected


# --------------------------------------------------------------------------
# 4. Public exposure: an HTTP listener that serves; API Gateway partitions
# --------------------------------------------------------------------------

@pytest.mark.parametrize("listeners,https", [
    ([{"Protocol": "HTTPS"}, {"Protocol": "HTTP", "DefaultActions": [{"Type": "forward"}]}], False),
    ([{"Protocol": "HTTPS"}, {"Protocol": "HTTP", "DefaultActions": [
        {"Type": "redirect", "RedirectConfig": {"Protocol": "HTTPS"}}]}], True),
])
def test_alb_http_listener_that_serves_is_not_https(listeners, https):
    from unittest.mock import MagicMock, patch
    from kosty.providers.aws.error_utils import collect_contained_errors
    from kosty.providers.aws.services.public_exposure import service as pe
    elb = MagicMock()
    elb.describe_listeners.return_value = {"Listeners": listeners}
    session = MagicMock()
    session.client.return_value = elb
    lb = {"LoadBalancerName": "a", "LoadBalancerArn": "arn:aws:elasticloadbalancing:us-east-1:1:loadbalancer/app/a/x",
          "Scheme": "internet-facing", "Type": "application"}
    with patch.object(pe, "iter_items", return_value=iter([lb])), \
            patch.object(pe, "get_account_id", return_value="123456789012"), \
            patch.object(pe.PublicExposureService, "_get_waf_acl_resource_arns", return_value=set()):
        with collect_contained_errors("t", "us-east-1"):
            [finding] = pe.PublicExposureService()._check_load_balancers(session, "us-east-1")
    assert ("HTTPS ✓" in finding["Issue"]) is https


def test_api_gateway_stage_arn_uses_the_region_partition():
    import inspect
    from kosty.providers.aws.services.public_exposure import service
    assert "arn:aws:apigateway" not in inspect.getsource(service)


# --------------------------------------------------------------------------
# 5. Aurora is priced at the RDS MySQL rate with a note
# --------------------------------------------------------------------------

def test_aurora_price_note():
    from kosty.providers.aws.services._pricing import engine_price_note
    assert "Aurora" in engine_price_note("aurora-mysql") and "Aurora" in engine_price_note("aurora-postgresql")
