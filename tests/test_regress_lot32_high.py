"""Regression tests for lot 32 (3.12.1): high findings of the 6th audit and regressions of
3.11.1 / 3.12.0.

- "administrator" (iam-008, iam-018) is decided by IAM write access: Allow NotAction X
  is as admin as Allow * + Deny X, and a guardrail Deny on ec2:RunInstances does not
  make an administrator safe;
- a Deny on every role (role/*) removes PassRole / AssumeRole; a NotResource Deny on
  the caller's own user is kept;
- ec2-002 does not price GPU instances, Capacity Blocks or Dedicated Host instances
  at their On-Demand price; sagemaker-001 skips endpoints scaled to zero.
"""

import copy
from datetime import datetime, timedelta, timezone

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS, stub_ec2_network, stub_metric_data
from tests.test_regress_lot20_security_high import FILTER, _managed
from tests.test_regress_lot25_iam import _snapshot, _user

OLD = datetime.now(timezone.utc) - timedelta(days=90)
ADMIN = {"Effect": "Allow", "Action": "*", "Resource": "*"}


# --------------------------------------------------------------------------
# 1. Administrator = IAM write access
# --------------------------------------------------------------------------

def _iam_008(user):
    from kosty.providers.aws.services.iam.check_admin_no_mfa import check_admin_no_mfa
    aws = _snapshot(users=[copy.deepcopy(user)])
    iam = aws.stub("iam")
    iam.add_response("list_mfa_devices", {"MFADevices": []}, {"UserName": user["UserName"]})
    with aws, collect_contained_errors("t", "us-east-1") as errors:
        iam.assert_no_pending_responses = lambda: None
        out = [f.resource_id for f in check_admin_no_mfa(session=aws.session, region=aws.region)]
    assert errors.messages == []
    return out


@pytest.mark.parametrize("statements,admin", [
    ([{"Effect": "Allow", "NotAction": "organizations:LeaveOrganization", "Resource": "*"}], True),
    ([ADMIN, {"Effect": "Deny", "Action": "organizations:LeaveOrganization", "Resource": "*"}], True),
    ([ADMIN, {"Effect": "Deny", "Action": "ec2:RunInstances", "Resource": "*"}], True),
    ([ADMIN, {"Effect": "Deny", "Action": ["s3:*", "lambda:*"], "Resource": "*"}], True),
    ([ADMIN, {"Effect": "Deny", "Action": "iam:*", "Resource": "*"}], False),          # PowerUser built with a Deny
    ([{"Effect": "Allow", "NotAction": ["iam:*", "organizations:*"], "Resource": "*"}], False),  # PowerUserAccess
    ([{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}], False),
])
def test_iam_008_administrator_is_decided_by_iam_write_access(statements, admin):
    """Bug: Allow NotAction LeaveOrganization was not admin while Allow * + Deny
    LeaveOrganization was; and Allow * + a guardrail Deny on ec2:RunInstances (or s3,
    lambda) was no longer admin although the user keeps iam:* and can remove the Deny.
    Expected: admin = everything allowed and the IAM write actions not denied."""
    assert _iam_008(_user("alice", *statements)) == (["alice"] if admin else [])


def test_iam_018_full_admin_with_a_notaction_grant():
    from kosty.providers.aws.services.iam.check_privilege_escalation import check_privilege_escalation
    aws = _snapshot(users=[_user("bob", {"Effect": "Allow", "NotAction": "organizations:LeaveOrganization",
                                         "Resource": "*"})])
    with aws:
        issues = [f.issue for f in check_privilege_escalation(session=aws.session, region=aws.region)]
    assert issues == ["User has full administrator access (every escalation path)"]


# --------------------------------------------------------------------------
# 2. Deny scope: every role; NotResource on the caller's own user
# --------------------------------------------------------------------------

ALLOW_PASS = {"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances"], "Resource": "*"}


@pytest.mark.parametrize("resource", ["arn:aws:iam::*:role/*", f"arn:aws:iam::{ACCOUNT_ID}:role/*"])
def test_deny_on_every_role_removes_passrole(resource):
    """Bug: only Resource * (or an ARN ending in :*) counted as everywhere, so a Deny
    iam:PassRole on role/* (every role, all PassRole can target) was ignored and iam-014
    still reported "iam:PassRole with wildcard resource"."""
    from kosty.providers.aws.services.iam.check_escalation_policies import check_passrole_permissions
    deny = {"Effect": "Deny", "Action": "iam:PassRole", "Resource": resource}
    aws = _snapshot(policies=[_managed("p", ALLOW_PASS, deny)])
    with aws:
        assert check_passrole_permissions(session=aws.session, region=aws.region) == []


def test_deny_on_some_roles_still_leaves_passrole():
    """Control (lot 25): role/admin-* protects some roles only."""
    from kosty.providers.aws.services.iam.check_escalation_policies import check_passrole_permissions
    deny = {"Effect": "Deny", "Action": "iam:PassRole", "Resource": "arn:aws:iam::*:role/admin-*"}
    aws = _snapshot(policies=[_managed("p", ALLOW_PASS, deny)])
    with aws:
        assert [f.issue for f in check_passrole_permissions(session=aws.session, region=aws.region)] == [
            "iam:PassRole with wildcard resource"]


def test_deny_on_every_role_does_not_remove_user_actions():
    from kosty.providers.aws.services.iam._permissions import _Permissions, _extract
    perms = _Permissions()
    _extract({"Statement": [{"Effect": "Allow", "Action": "iam:*", "Resource": "*"},
                            {"Effect": "Deny", "Action": "iam:*", "Resource": "arn:aws:iam::*:role/*"}]}, perms)
    assert not perms.allows("iam:PassRole")
    assert perms.allows("iam:CreateAccessKey")


@pytest.mark.parametrize("not_resource", [f"arn:aws:iam::{ACCOUNT_ID}:user/${{aws:username}}",
                                          "arn:aws:iam::*:user/${aws:username}"])
def test_notresource_deny_on_own_user_is_kept(not_resource):
    """Bug: with the account field left as *, the Deny "everything but my own user" was
    dropped (the account-field rule marked it broad for sts) and CreateAccessKey on every
    user looked allowed."""
    from kosty.providers.aws.services.iam._permissions import _Permissions, _extract
    perms = _Permissions()
    _extract({"Statement": [{"Effect": "Allow", "Action": "iam:CreateAccessKey", "Resource": "*"},
                            {"Effect": "Deny", "Action": "iam:CreateAccessKey", "NotResource": not_resource}]}, perms)
    assert not perms.allows("iam:CreateAccessKey")


# --------------------------------------------------------------------------
# 3. ec2-002 / ec2-003: GPU, Capacity Block, Dedicated Host
# --------------------------------------------------------------------------

def _ec2(check, instance_type, **extra):
    from kosty.providers.aws.services.ec2 import check_idle_instances, check_oversized_instances
    inst = {"InstanceId": "i-1", "InstanceType": instance_type, "LaunchTime": OLD,
            "State": {"Name": "running", "Code": 16}, **extra}
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_instances", {"Reservations": [{"Instances": [inst]}]},
                                 {"Filters": [{"Name": "instance-state-name", "Values": ["running"]}]})
    cw = aws.stub("cloudwatch")
    func = {"idle": check_idle_instances.check_idle_instances,
            "oversized": check_oversized_instances.check_oversized_instances}[check]
    with aws, collect_contained_errors("t", "us-east-1") as errors:
        stub_metric_data(cw, [("AWS/EC2", "CPUUtilization", [{"Name": "InstanceId", "Value": "i-1"}])],
                         [[2.0, 3.0]], 3600, "Average")
        if check == "idle":
            stub_ec2_network(cw, ["i-1"])   # lot 135: ec2-002 also needs low network I/O
        cw.assert_no_pending_responses = lambda: None   # ec2-003 skips some types before querying
        out = [(f.severity.name, f.monthly_savings, f.risk) for f in func(session=aws.session, region=aws.region)]
    assert errors.messages == []
    return out


@pytest.mark.parametrize("instance_type", ["p3.16xlarge", "g5.12xlarge", "inf2.xlarge", "trn1.32xlarge"])
def test_ec2_002_gpu_instances_are_not_priced_idle(instance_type):
    """Bug: a GPU instance busy on its GPUs runs at 1-3% CPU; ec2-002 called it idle
    (HIGH) and claimed its full price ($17,870/mo for a p3.16xlarge).
    Expected: kept, $0, MEDIUM, saying GPU use is not measured."""
    [(severity, savings, risk)] = _ec2("idle", instance_type)
    assert (severity, savings) == ("MEDIUM", 0)
    assert "not measured" in risk


@pytest.mark.parametrize("extra,word", [
    ({"InstanceLifecycle": "capacity-block"}, "Capacity Block"),
    ({"Placement": {"Tenancy": "host", "HostId": "h-0123456789abcdef0", "AvailabilityZone": "us-east-1a"}},
     "Dedicated Host"),
])
@pytest.mark.parametrize("check", ["idle", "oversized"])
def test_ec2_capacity_blocks_and_dedicated_hosts_have_no_on_demand_saving(check, extra, word):
    """Bug: a Capacity Block (prepaid) or an instance on a Dedicated Host (the host is
    billed) was given its On-Demand price as the saving ($560/mo for an m5.4xlarge)."""
    [(_severity, savings, risk)] = _ec2(check, "m5.4xlarge", **extra)
    assert savings == 0
    assert word in risk


def test_ec2_002_on_demand_instance_keeps_its_price():
    [(severity, savings, _risk)] = _ec2("idle", "m5.4xlarge")
    assert (severity, savings) == ("HIGH", 560.64)


# --------------------------------------------------------------------------
# 4. sagemaker-001: endpoints scaled to zero
# --------------------------------------------------------------------------

def _sagemaker(current_count):
    from kosty.providers.aws.services.sagemaker.check_idle_endpoints import check_idle_endpoints
    arn = f"arn:aws:sagemaker:us-east-1:{ACCOUNT_ID}:endpoint/ep"
    variant = {"VariantName": "AllTraffic"}
    if current_count is not None:
        variant.update(CurrentInstanceCount=current_count, DesiredInstanceCount=current_count)
    aws = StubbedAWS()
    sm = aws.stub("sagemaker")
    sm.add_response("list_endpoints", {"Endpoints": [{"EndpointName": "ep", "EndpointArn": arn, "CreationTime": OLD,
                    "LastModifiedTime": OLD, "EndpointStatus": "InService"}]}, {"StatusEquals": "InService"})
    sm.add_response("describe_endpoint", {"EndpointName": "ep", "EndpointArn": arn, "EndpointConfigName": "cfg",
                    "EndpointStatus": "InService", "CreationTime": OLD, "LastModifiedTime": OLD,
                    "ProductionVariants": [variant]}, {"EndpointName": "ep"})
    cw = aws.stub("cloudwatch")
    with aws, collect_contained_errors("t", "us-east-1") as errors:
        if current_count != 0:
            stub_metric_data(cw, [("AWS/SageMaker", "Invocations", [{"Name": "EndpointName", "Value": "ep"},
                             {"Name": "VariantName", "Value": "AllTraffic"}])], [[]], 86400, "Sum")
            sm.add_response("describe_endpoint_config", {
                "EndpointConfigName": "cfg", "EndpointConfigArn": f"arn:aws:sagemaker:us-east-1:{ACCOUNT_ID}:endpoint-config/cfg",
                "CreationTime": OLD, "ProductionVariants": [{"VariantName": "AllTraffic", "ModelName": "m",
                                                             "InitialInstanceCount": 1, "InstanceType": "ml.g5.2xlarge"}]},
                {"EndpointConfigName": "cfg"})
        out = [f.resource_id for f in check_idle_endpoints(session=aws.session, region=aws.region)]
    assert errors.messages == []
    return out


def test_sagemaker_001_endpoint_scaled_to_zero_is_not_billed():
    """Bug: an async / inference-component endpoint scaled to zero instances costs
    nothing idle, yet was reported CRITICAL "GPU instance billed 24/7"."""
    assert _sagemaker(0) == []


@pytest.mark.parametrize("current_count", [1, None])
def test_sagemaker_001_idle_running_endpoint_is_still_reported(current_count):
    assert _sagemaker(current_count) == ["ep"]
