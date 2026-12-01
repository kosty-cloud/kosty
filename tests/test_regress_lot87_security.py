"""Regression tests for lot 87 (3.13.1, 22nd audit): IAM permission model,
iam-009, public exposure, global duplicates.

Found with a 48,028-case differential harness (HEAD vs v3.13.0 vs an oracle
evaluating the policies on sample ARNs); the shapes below pin each root cause.
"""

from unittest.mock import MagicMock, patch

import pytest

from tests.test_regress_lot20_security_high import _role
from tests.test_regress_lot25_iam import _iam_014_015
from tests.test_regress_lot43_security import _iam_018

OWN, OTHER = "123456789012", "999999999999"
ALL = {"Effect": "Allow", "Action": "*", "Resource": "*"}
ADMIN = ["Role has full administrator access (every escalation path)"]
ASSUME = "Role can escalate via AssumeRoleWildcard"


# --------------------------------------------------------------------------
# 1. Allow + NotResource: only the principal's partition / every account counts
# --------------------------------------------------------------------------

@pytest.mark.parametrize("not_resource", [f"arn:aws:iam::{OTHER}:*", "arn:aws-cn:iam::*:*", "arn:aws:iam:::*",
                                          "arn:aws:ec2:*:*:*", "arn:aws:sts::*:*"])
def test_not_resource_elsewhere_leaves_an_administrator(not_resource):
    """Bug (lot 65/69): NotResource on another account's / partition's IAM (or
    another service) removed every IAM action: no finding at all."""
    assert _iam_018(_role("r", {"Effect": "Allow", "Action": "*", "NotResource": not_resource})) == ADMIN


def test_not_resource_own_account_iam_keeps_assume_role_elsewhere():
    statement = {"Effect": "Allow", "Action": "sts:AssumeRole", "NotResource": f"arn:aws:iam::{OWN}:*"}
    assert ASSUME in _iam_018(_role("r", statement))


# --------------------------------------------------------------------------
# 2. Typed Deny: only every resource of the type, as written
# --------------------------------------------------------------------------

@pytest.mark.parametrize("deny,lost", [
    ({"Effect": "Deny", "Action": "*", "Resource": "arn:aws:iam::*:role/*/*"}, None),
    ({"Effect": "Deny", "Action": "lambda:*", "Resource": "arn:aws:lambda:*:*:function:*:*"}, None),
    ({"Effect": "Deny", "Action": "glue:*", "Resource": "arn:aws:glue:*:*:devendpoint/*"}, None),
    ({"Effect": "Deny", "Action": "glue:*", "Resource": "arn:aws:glue:*:*:devEndpoint/*"},
     "Role can escalate via PassRole+Glue"),
])
def test_typed_deny_must_cover_every_resource_of_the_type(deny, lost):
    """Bug (lot 40/76): role/*/* (roles with a path), function:*:* (qualified
    ARNs) and a lowercased devendpoint were "every resource of the type"."""
    allow = {"Effect": "Allow", "Action": ["iam:PassRole", "lambda:*", "glue:*", "sts:AssumeRole"], "Resource": "*"}
    issues = _iam_018(_role("r", allow, deny))
    if lost is None:
        assert "Role can escalate via PassRole+Lambda" in issues and "Role can escalate via PassRole+Glue" in issues
    else:
        assert lost not in issues


# --------------------------------------------------------------------------
# 3. Deny NotResource on non-role ARNs; sts ARNs are not roles
# --------------------------------------------------------------------------

@pytest.mark.parametrize("not_resource", ["arn:aws:iam::*:user/bob", "arn:aws:sts::*:assumed-role/*",
                                          "arn:aws:iam::*:role/${aws:username}"])
def test_deny_everything_but_non_roles_denies_assume_role(not_resource):
    """Bug (lot 80): any IAM ARN with a wildcard account (or an sts ARN) kept
    AssumeRole: iam-018 / iam-015 on a principal that can do nothing."""
    deny = {"Effect": "Deny", "Action": "*", "NotResource": not_resource}
    assert _iam_018(_role("r", ALL, deny)) == []
    assert _iam_014_015("check_wildcard_assume_role", ALL, deny) == []


@pytest.mark.parametrize("statement", [
    {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "arn:aws:sts::*:*"},
    {"Effect": "Allow", "Action": "iam:*", "Resource": "arn:aws-cn:iam::*:role/*"},
])
def test_no_grant_from_sts_arns_or_another_partition(statement):
    assert _iam_018(_role("r", statement)) == []


def test_deny_on_sts_arns_leaves_an_administrator():
    """A Deny on sts ARNs (sessions) removes no role: AssumeRole and the rest stay."""
    deny = {"Effect": "Deny", "Action": "*", "Resource": "arn:aws:sts::*:*"}
    assert _iam_018(_role("r", ALL, deny)) == ADMIN


# --------------------------------------------------------------------------
# 4. Wildcards matching one IAM type only; other accounts' roles denied
# --------------------------------------------------------------------------

def test_u_star_is_users_only():
    """Bug: iam:* on u* was all of IAM (PassRole, AttachRolePolicy, AssumeRole)."""
    issues = _iam_018(_role("r", {"Effect": "Allow", "Action": ["iam:*", "sts:*"], "Resource": "arn:aws:iam::*:u*"}))
    assert not any(p in i for i in issues for p in ("PassRole", "AttachRolePolicy", "AssumeRole"))
    assert "Role can escalate via AttachUserPolicy" in issues


def test_deny_on_the_same_other_account_roles_cancels_the_grant():
    allow = {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": f"arn:aws:iam::{OTHER}:role/*"}
    deny = {"Effect": "Deny", "Action": "sts:AssumeRole", "Resource": f"arn:aws:iam::{OTHER}:*"}
    assert _iam_018(_role("r", allow, deny)) == []
    other = {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "arn:aws:iam::888888888888:role/*"}
    assert ASSUME in _iam_018(_role("r", allow, other, deny))


# --------------------------------------------------------------------------
# 5. iam-009: an API Gateway id is no resource type
# --------------------------------------------------------------------------

def test_execute_api_id_is_not_a_type():
    from kosty.providers.aws.services.iam.check_wildcard_policies import _wildcard_finding
    statement = {"Effect": "Allow", "Action": "execute-api:Invoke",
                 "Resource": "arn:aws:execute-api:us-east-1:123456789012:a1b2c3d4e5/*"}
    assert _wildcard_finding({"Statement": [statement]})[0] is None


# --------------------------------------------------------------------------
# 6. Public exposure: unreadable listeners / rules are "unknown"; global ARNs
# --------------------------------------------------------------------------

def _lb_issue(describe_listeners=None, rules_error=None):
    from botocore.exceptions import ClientError
    from kosty.providers.aws.error_utils import collect_contained_errors
    from kosty.providers.aws.services.public_exposure import service as pe
    denied = ClientError({"Error": {"Code": "AccessDenied", "Message": "x"}}, "Describe")
    elb = MagicMock()
    if describe_listeners is None:
        elb.describe_listeners.side_effect = denied
    else:
        elb.describe_listeners.return_value = {"Listeners": describe_listeners}
    if rules_error:
        elb.describe_rules.side_effect = denied
    session = MagicMock()
    session.client.return_value = elb
    lb = {"LoadBalancerName": "a", "LoadBalancerArn": "arn:aws:elasticloadbalancing:us-east-1:1:loadbalancer/app/a/x",
          "Scheme": "internet-facing", "Type": "application"}
    with patch.object(pe, "iter_items", return_value=iter([lb])), \
            patch.object(pe, "get_account_id", return_value=OWN), \
            patch.object(pe.PublicExposureService, "_get_waf_acl_resource_arns", return_value=set()):
        with collect_contained_errors("t", "us-east-1"):
            return [f["Issue"] for f in pe.PublicExposureService()._check_load_balancers(session, "us-east-1")]


def test_unreadable_listeners_keep_the_load_balancer():
    [issue] = _lb_issue(describe_listeners=None)
    assert "HTTPS unknown (listeners unreadable)" in issue


def test_unreadable_rules_are_unknown_not_clear_text():
    redirect = [{"Type": "redirect", "RedirectConfig": {"Protocol": "HTTPS"}}]
    [issue] = _lb_issue([{"Protocol": "HTTPS"}, {"Protocol": "HTTP", "ListenerArn": "l", "DefaultActions": redirect}],
                        rules_error=True)
    assert "HTTPS unknown (listener rules unreadable)" in issue


def test_cloudfront_arn_from_the_api_in_china():
    from kosty.providers.aws.arn_utils import exposure_arn
    arn = "arn:aws-cn:cloudfront::123456789012:distribution/E1"
    assert exposure_arn("CloudFront", "E1", "global", OWN, {"ARN": arn}) == arn


# --------------------------------------------------------------------------
# 7. Global duplicates: never two findings of the same region
# --------------------------------------------------------------------------

def test_two_access_keys_of_one_user_stay_two_findings():
    from kosty.core.engine import _without_global_duplicates
    from kosty.core.models import Finding, FindingType, Severity
    arn = f"arn:aws:iam::{OWN}:user/bob"
    keys = [Finding(check_id="aws-iam-006", service="IAM", resource_id="bob", region="us-east-1", account_id=OWN,
                    issue="Active key unused for 90+ days", severity=Severity.MEDIUM,
                    finding_type=FindingType.SECURITY, risk="r", arn=arn) for _ in range(2)]
    assert len(_without_global_duplicates(keys, ["us-east-1"])) == 2
