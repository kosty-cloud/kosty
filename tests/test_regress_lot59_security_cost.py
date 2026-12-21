"""Regression tests for lot 59 (3.13.1, iteration 7): security and cost findings of the 13th audit."""

from datetime import datetime, timedelta, timezone

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import StubbedAWS, stub_metric_data
from tests.test_regress_lot20_security_high import _iam_012, _managed
from tests.test_regress_lot25_iam import _iam_018, _snapshot, _user
from tests.test_regress_lot53_nat_security import _list_series, _per_az, _regional

OLD = datetime.now(timezone.utc) - timedelta(days=400)
SELF = "arn:aws:iam::*:user/${aws:username}"
SELF_WRITES = ["iam:PutUserPolicy", "iam:AttachUserPolicy", "iam:DeleteUserPermissionsBoundary",
               "iam:PutUserPermissionsBoundary"]


def _public(condition, effect="Allow"):
    from kosty.providers.aws.policy_utils import public_statements
    base = {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}
    if effect == "Deny":
        doc = {"Statement": [base, {"Effect": "Deny", "Principal": "*", "Action": "s3:*",
                                    "Resource": "arn:aws:s3:::b/*", "Condition": condition}]}
    else:
        doc = {"Statement": [dict(base, Condition=condition)]}
    return bool(public_statements(doc))


# --------------------------------------------------------------------------
# 1. ${aws:ResourceOrgID} / ${aws:ResourceAccount} restrict the caller
# --------------------------------------------------------------------------

@pytest.mark.parametrize("condition", [
    {"StringEquals": {"aws:PrincipalOrgID": "${aws:ResourceOrgID}"}},
    {"StringEquals": {"aws:PrincipalAccount": "${aws:ResourceAccount}"}},
])
def test_resource_side_policy_variables_restrict_the_caller(condition):
    """Bug (lot 55): every "${" value was "matches every caller": the documented
    "my organization only" bucket policy was public again (s3-009 HIGH)."""
    assert not _public(condition)


def test_deny_unless_my_org_via_variable_is_a_restriction():
    assert not _public({"StringNotEquals": {"aws:PrincipalOrgID": "${aws:ResourceOrgID}"}}, effect="Deny")


def test_iam_012_cross_account_trust_pinned_to_own_org_via_variable():
    statement = {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": "arn:aws:iam::999999999999:root"},
                 "Condition": {"StringEquals": {"aws:PrincipalOrgID": "${aws:ResourceOrgID}"}}}
    assert _iam_012(statement) == []


def test_caller_side_variable_still_restricts_nothing():
    assert _public({"StringEquals": {"aws:PrincipalAccount": "${aws:PrincipalAccount}"}})


@pytest.mark.parametrize("value", ["111111111111", "111111111111:bob"])
def test_aws_userid_of_root_or_federated_user_pins(value):
    assert not _public({"StringEquals": {"aws:userid": value}})


# --------------------------------------------------------------------------
# 2. iam-018: Deny on one's own user; own-user rules in a boundary
# --------------------------------------------------------------------------

def test_deny_on_own_user_removes_the_own_user_escalation():
    """Bug (lot 55): a Deny on user/${aws:username} was ignored: CRITICAL anyway."""
    allow = {"Effect": "Allow", "Action": "iam:*", "Resource": SELF}
    deny = {"Effect": "Deny", "Action": SELF_WRITES, "Resource": SELF}
    assert _iam_018(users=[_user("alice", allow, deny)]) == []


def test_deny_on_own_user_keeps_a_grant_on_every_user():
    allow = {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": "*"}
    deny = {"Effect": "Deny", "Action": "iam:PutUserPolicy", "Resource": SELF}
    issues = [issue for _severity, issue in _iam_018(users=[_user("alice", allow, deny)])]
    assert "User can escalate via PutUserPolicy" in issues


def _bounded_user(identity, *boundary_statements):
    boundary = _managed("b", *boundary_statements)
    user = _user("alice", *identity)
    user["PermissionsBoundary"] = {"PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": boundary["Arn"]}
    return user, boundary


def test_boundary_allowing_own_user_writes_keeps_the_escalation():
    """Bug: the boundary had no user path: its own-user Allow never applied."""
    from kosty.providers.aws.services.iam.check_privilege_escalation import check_privilege_escalation
    identity = [{"Effect": "Allow", "Action": SELF_WRITES, "Resource": SELF}]
    # (lot 168: the boundary admits a path the user lacks, else the admin policy it writes is
    # capped to what it has already: no escalation)
    user, boundary = _bounded_user(identity, {"Effect": "Allow", "Action": ["s3:*", "iam:PassRole", "lambda:*"],
                                              "Resource": "*"},
                                   {"Effect": "Allow", "Action": SELF_WRITES, "Resource": SELF})
    aws = _snapshot(users=[user], policies=[boundary])
    with aws:
        with collect_contained_errors("t", "us-east-1"):
            issues = [f.issue for f in check_privilege_escalation(session=aws.session, region=aws.region)]
    assert "User can escalate via PutUserPolicy" in issues


# --------------------------------------------------------------------------
# 3. nat-001: one ListMetrics failure leaves the other gateways judged
# --------------------------------------------------------------------------

def test_list_metrics_failure_does_not_drop_zonal_gateways():
    """Bug (lot 56): ListMetrics inside the region-wide try: one failure dropped
    every NAT gateway of the region, zonal ones included."""
    from kosty.providers.aws.services.nat.check_unused_nat_gateways import check_unused_nat_gateways
    zonal = {"NatGatewayId": "nat-z", "VpcId": "vpc-1", "State": "available", "ConnectivityType": "public",
             "SubnetId": "subnet-1", "CreateTime": OLD}
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_nat_gateways", {"NatGateways": [zonal, _regional()]})
    cw = aws.stub("cloudwatch")
    cw.add_client_error("list_metrics", "Throttling", "Rate exceeded", http_status_code=400)
    stub_metric_data(cw, [("AWS/NATGateway", "BytesOutToDestination", [{"Name": "NatGatewayId", "Value": "nat-z"}])],
                     [[]], 86400, "Sum")
    with aws:
        with collect_contained_errors("t", "us-east-1") as errors:
            out = check_unused_nat_gateways(session=aws.session, region=aws.region)
    assert [f.resource_id for f in out] == ["nat-z"] and errors.messages


def test_regional_nat_without_any_series_is_not_judged():
    """The lot 56 "no series" test used a gateway with no AZ (skipped anyway)."""
    from kosty.providers.aws.services.nat.check_unused_nat_gateways import check_unused_nat_gateways
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_nat_gateways", {"NatGateways": [_regional()]})
    _list_series(aws.stub("cloudwatch"), "")
    with aws:
        with collect_contained_errors("t", "us-east-1"):
            assert check_unused_nat_gateways(session=aws.session, region=aws.region) == []


def test_regional_nat_is_judged_on_at_most_14_days():
    """ListMetrics only lists series with data in the last 14 days: a longer window
    could call a gateway that left an AZ "0 bytes"."""
    from kosty.providers.aws.services.nat.check_unused_nat_gateways import check_unused_nat_gateways
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_nat_gateways", {"NatGateways": [_regional()]})
    cw = aws.stub("cloudwatch")
    _list_series(cw, "abc")
    stub_metric_data(cw, _per_az(), [[], [], []], 86400, "Sum")
    with aws:
        with collect_contained_errors("t", "us-east-1"):
            [finding] = check_unused_nat_gateways(session=aws.session, region=aws.region, days=30)
    assert "(14 days, 0 bytes)" in finding.issue


def test_ec2_002_text_matches_its_saving():
    import inspect
    from kosty.providers.aws.services.ec2 import check_idle_instances
    assert "80-95%" not in inspect.getsource(check_idle_instances)
