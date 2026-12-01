"""Regression tests for lot 58 (3.13.1, iteration 6): test gaps found by the 12th audit's mutations."""

import pytest
from botocore.stub import ANY
from click import Command, Context

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS
from tests.test_regress_lot20_security_high import _managed
from tests.test_regress_lot25_iam import _snapshot, _user
from tests.test_regress_lot53_nat_security import _list_series, _nat_001, _per_az, _regional


# --------------------------------------------------------------------------
# 1. ebs-005: the BPA state is read only with public snapshots; its error is recorded
# --------------------------------------------------------------------------

def test_bpa_state_not_read_without_public_snapshots():
    """Calling GetSnapshotBlockPublicAccessState in every region survived: every
    region would then need the new permission."""
    from kosty.providers.aws.services.ebs.check_public_snapshots import check_public_snapshots
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_snapshots", {"Snapshots": []},
                                 {"OwnerIds": [ACCOUNT_ID], "RestorableByUserIds": ["all"]})
    with aws:   # an unexpected BPA call fails the Stubber
        with collect_contained_errors("t", "us-east-1") as errors:
            assert check_public_snapshots(session=aws.session, region=aws.region) == []
    assert errors.messages == []


def test_bpa_state_denied_is_recorded_and_snapshots_reported():
    """Dropping record_check_error survived: the AccessDenied of an old policy
    (exit 4, upgrade notes) must be visible, and the snapshot still reported."""
    from kosty.providers.aws.services.ebs.check_public_snapshots import check_public_snapshots
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_response("describe_snapshots", {"Snapshots": [{"SnapshotId": "snap-1", "OwnerId": ACCOUNT_ID,
                                                           "VolumeSize": 8, "State": "completed"}]},
                     {"OwnerIds": [ACCOUNT_ID], "RestorableByUserIds": ["all"]})
    ec2.add_client_error("get_snapshot_block_public_access_state", "UnauthorizedOperation", "denied")
    with aws:
        with collect_contained_errors("t", "us-east-1") as errors:
            out = check_public_snapshots(session=aws.session, region=aws.region)
    assert [f.resource_id for f in out] == ["snap-1"]
    assert any("UnauthorizedOperation" in m for m in errors.messages)


# --------------------------------------------------------------------------
# 2. nat-001: one AZ series unknown makes the gateway unknown
# --------------------------------------------------------------------------

def test_regional_nat_with_one_unknown_az_is_not_idle():
    """`any` -> `all` on the per-AZ keys survived: a failed AZ query with the others
    at zero reported the gateway idle."""
    from kosty.providers.aws.services.nat.check_unused_nat_gateways import check_unused_nat_gateways
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_nat_gateways", {"NatGateways": [_regional()]})
    cw = aws.stub("cloudwatch")
    _list_series(cw, "abc")
    queries = _per_az()
    cw.add_response("get_metric_data", {"MetricDataResults": [
        {"Id": "q0", "Values": [], "StatusCode": "Complete"},
        {"Id": "q1", "Values": [], "StatusCode": "InternalError"},
        {"Id": "q2", "Values": [], "StatusCode": "Complete"}]},
        {"MetricDataQueries": [{"Id": f"q{i}", "MetricStat": {"Metric": {"Namespace": ns, "MetricName": name,
                                                                         "Dimensions": dims},
                                                              "Period": 86400, "Stat": "Sum"}, "ReturnData": True}
                               for i, (ns, name, dims) in enumerate(queries)],
         "StartTime": ANY, "EndTime": ANY})
    with aws:
        with collect_contained_errors("t", "us-east-1") as errors:
            assert check_unused_nat_gateways(session=aws.session, region=aws.region) == []
    assert errors.messages and not any("KeyError" in m for m in errors.messages)   # unknown, not a crash


def test_idle_regional_nat_helper_still_reports():
    assert len(_nat_001(_regional(), _per_az(), [[], [], []])) == 1


# --------------------------------------------------------------------------
# 3. Exit codes: 5 never overrides 4
# --------------------------------------------------------------------------

def test_unavailable_profile_does_not_override_access_denied():
    from kosty.cli.utils import exit_with_status
    with pytest.raises(Exception) as raised:
        exit_with_status(Context(Command("x")), ["aws-ec2-001 [us-east-1]: AccessDenied"], unavailable_failed=True)
    assert getattr(raised.value, "exit_code", None) == 4


# --------------------------------------------------------------------------
# 4. iam-018: a boundary limits the own-user escalation
# --------------------------------------------------------------------------

def test_boundary_without_put_user_policy_blocks_self_escalation():
    from kosty.providers.aws.services.iam.check_privilege_escalation import check_privilege_escalation
    statement = {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": "arn:aws:iam::*:user/${aws:username}"}
    boundary = _managed("b", {"Effect": "Allow", "Action": "s3:*", "Resource": "*"})
    user = _user("alice", statement)
    user["PermissionsBoundary"] = {"PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": boundary["Arn"]}
    aws = _snapshot(users=[user], policies=[boundary])
    with aws:
        with collect_contained_errors("t", "us-east-1") as errors:
            assert check_privilege_escalation(session=aws.session, region=aws.region) == []
    assert errors.messages == []
