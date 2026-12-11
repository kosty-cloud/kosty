"""Regression tests (lot 10b): remaining false negatives.

Offline: botocore Stubber via tests.aws_stubs.StubbedAWS.
"""

import json
from datetime import datetime, timedelta, timezone

import pytest

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS, stub_metric_data

NOW = datetime.now(timezone.utc)
OLD = NOW - timedelta(days=400)


def _version(doc):
    return {"PolicyVersion": {"Document": json.dumps(doc), "VersionId": "v1", "IsDefaultVersion": True}}


@pytest.mark.parametrize("check_name,statement", [
    ("check_passrole_permissions", {"Effect": "Allow", "Action": "iam:Pass*", "Resource": "*"}),
    ("check_passrole_permissions", {"Effect": "Allow", "NotAction": "s3:*", "Resource": "*"}),
    ("check_passrole_permissions", {"Effect": "Allow", "Action": "iam:PassRole",
                                    "Resource": "arn:aws:iam::*:role/*"}),
    ("check_wildcard_assume_role", {"Effect": "Allow", "Action": "sts:Assume*", "Resource": "*"}),
])
def test_iam_014_015_read_policies_like_iam_018(check_name, statement):
    """Bug: iam-014/015 only matched exact action names on Resource '*'
    (no partial wildcard, NotAction or resource pattern)."""
    from kosty.providers.aws.services.iam import check_escalation_policies as mod
    aws = StubbedAWS().no_iam_authorization_details()  # per-resource path
    iam = aws.stub("iam")
    arn = f"arn:aws:iam::{ACCOUNT_ID}:policy/p"
    # no user, group or role holds an inline policy: the managed policy alone grants it
    iam.add_response("list_users", {"Users": []})
    iam.add_response("list_groups", {"Groups": []})
    iam.add_response("list_roles", {"Roles": []})
    iam.add_response("list_policies", {"Policies": [{"PolicyName": "p", "Arn": arn, "DefaultVersionId": "v1"}]},
                     {"Scope": "Local", "OnlyAttached": True})  # unattached policies grant nothing (lot 21)
    iam.add_response("get_policy_version", _version({"Statement": [statement]}), {"PolicyArn": arn, "VersionId": "v1"})
    with aws:
        assert len(getattr(mod, check_name)(session=aws.session, region=aws.region)) == 1


def test_shadow_ai_sees_wildcard_actions():
    """Bug: an inline Action '*' or 'bedrock:*' role was never detected."""
    from kosty.providers.aws.services.bedrock.check_shadow_ai import check_shadow_ai
    aws = StubbedAWS().no_iam_authorization_details()  # per-resource path
    iam = aws.stub("iam")
    role = {"Path": "/", "RoleName": "ml", "RoleId": "AROAMLMLMLMLMLMLMLM1",
            "Arn": f"arn:aws:iam::{ACCOUNT_ID}:role/ml", "CreateDate": OLD}
    iam.add_response("list_roles", {"Roles": [role]})
    # (3.13.0: no policy-name pass before reading the policies themselves)
    iam.add_response("list_role_policies", {"PolicyNames": ["inline"]}, {"RoleName": "ml"})
    iam.add_response("get_role_policy", {"RoleName": "ml", "PolicyName": "inline", "PolicyDocument": json.dumps(
        {"Statement": {"Effect": "Allow", "Action": "bedrock:*", "Resource": "*"}})},
        {"RoleName": "ml", "PolicyName": "inline"})
    iam.add_response("list_attached_role_policies", {"AttachedPolicies": []}, {"RoleName": "ml"})
    iam.add_response("list_role_tags", {"Tags": []}, {"RoleName": "ml"})
    with aws:
        assert [f.resource_id for f in check_shadow_ai(session=aws.session, region=aws.region)] == ["ml"]


def _user():
    return {"UserName": "bob", "UserId": "AIDABOBBOBBOBBOBBOB1", "Arn": f"arn:aws:iam::{ACCOUNT_ID}:user/bob",
            "Path": "/", "CreateDate": OLD}


def test_admin_detection_by_policy_content_not_name():
    """Bug: 'Administrator' in PolicyName was the admin test: AWSCloud9Administrator
    users were 'admin', inline '*' on '*' admins were missed."""
    from kosty.providers.aws.services.iam.check_admin_no_mfa import check_admin_no_mfa
    aws = StubbedAWS().no_iam_authorization_details()  # per-resource path
    iam = aws.stub("iam")
    iam.add_response("list_users", {"Users": [_user()]})
    # 3.13.1 (lot 65): read by content through _get_actions only (no shortcut).
    iam.add_response("list_user_policies", {"PolicyNames": ["god"]}, {"UserName": "bob"})
    iam.add_response("get_user_policy", {"UserName": "bob", "PolicyName": "god", "PolicyDocument": json.dumps(
        {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})}, {"UserName": "bob", "PolicyName": "god"})
    iam.add_response("list_attached_user_policies", {"AttachedPolicies": []}, {"UserName": "bob"})
    iam.add_response("list_groups_for_user", {"Groups": []}, {"UserName": "bob"})
    iam.add_response("get_user", {"User": _user()}, {"UserName": "bob"})   # an admin: its boundary (lot 179)
    iam.add_response("list_mfa_devices", {"MFADevices": []}, {"UserName": "bob"})
    with aws:
        assert [f.resource_id for f in check_admin_no_mfa(session=aws.session, region=aws.region)] == ["bob"]


def test_inline_policies_on_groups_are_reported():
    from kosty.providers.aws.services.iam.check_inline_policies import check_inline_policies
    aws = StubbedAWS().no_iam_authorization_details()  # per-resource path
    iam = aws.stub("iam")
    iam.add_response("list_users", {"Users": []})
    iam.add_response("list_groups", {"Groups": [{"GroupName": "ops", "GroupId": "AGPAOPSOPSOPSOPSOPS1", "Path": "/",
                                                 "Arn": f"arn:aws:iam::{ACCOUNT_ID}:group/ops", "CreateDate": OLD}]})
    iam.add_response("list_group_policies", {"PolicyNames": ["inline"]}, {"GroupName": "ops"})
    iam.add_response("list_roles", {"Roles": []})
    with aws:
        assert [f.resource_id for f in check_inline_policies(session=aws.session, region=aws.region)] == ["ops"]


@pytest.mark.parametrize("module,check_name,cluster", [
    ("check_no_encryption_at_rest", "check_no_encryption_at_rest",
     {"CacheClusterId": "solo", "Engine": "redis", "AtRestEncryptionEnabled": False}),
    ("check_no_encryption_in_transit", "check_no_encryption_in_transit",
     {"CacheClusterId": "mc", "Engine": "memcached", "TransitEncryptionEnabled": False}),
])
def test_standalone_elasticache_clusters_are_checked(module, check_name, cluster):
    """Bug: only replication groups were read; single-node Redis and Memcached
    clusters were never examined."""
    import importlib
    check = getattr(importlib.import_module(f"kosty.providers.aws.services.elasticache.{module}"), check_name)
    aws = StubbedAWS()
    ec = aws.stub("elasticache")
    ec.add_response("describe_replication_groups", {"ReplicationGroups": []})
    ec.add_response("describe_cache_clusters", {"CacheClusters": [cluster, dict(cluster, CacheClusterId="node",
                                                                                ReplicationGroupId="rg")]})
    with aws:
        assert [f.resource_id for f in check(session=aws.session, region=aws.region)] == [cluster["CacheClusterId"]]


def test_account_without_any_budget_is_reported():
    """Bug: DescribeBudgets answers NotFoundException when there is no budget;
    it was treated as a normal 'nothing found' and no finding was emitted."""
    from kosty.providers.aws.services.bedrock.check_no_budget_limits import check_no_budget_limits
    aws = StubbedAWS()
    aws.stub("budgets").add_client_error("describe_budgets", "NotFoundException", http_status_code=404,
                                         expected_params={"AccountId": ACCOUNT_ID, "ShowFilterExpression": True})
    with aws:
        assert len(check_no_budget_limits(session=aws.session, region=aws.region)) == 1


def test_rds_wide_cidr_sees_ipv6_and_reports_each_db_once():
    from kosty.providers.aws.services.rds.check_wide_cidr_sg import check_wide_cidr_sg
    aws = StubbedAWS()
    aws.stub("rds").add_response("describe_db_instances", {"DBInstances": [{
        "DBInstanceIdentifier": "db1", "DBInstanceArn": f"arn:aws:rds:us-east-1:{ACCOUNT_ID}:db:db1",
        "VpcSecurityGroups": [{"VpcSecurityGroupId": "sg-1"}, {"VpcSecurityGroupId": "sg-2"}]}]})
    ec2 = aws.stub("ec2")
    # one batched DescribeSecurityGroups for every group of every database
    ec2.add_response("describe_security_groups", {"SecurityGroups": [
        {"GroupId": "sg-1", "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]},
            {"IpProtocol": "tcp", "FromPort": 3306, "ToPort": 3306, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]},
        {"GroupId": "sg-2", "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}]}]},
        {"GroupIds": ["sg-1", "sg-2"]})
    with aws:
        findings = check_wide_cidr_sg(session=aws.session, region=aws.region)
    assert len(findings) == 1
    assert "10.0.0.0/8" in findings[0].issue and "::/0" in findings[0].issue


def test_redundant_nat_gateways_grouped_by_az_not_subnet():
    """Bug: NATs in two subnets of the same AZ were not redundant (grouping by subnet)."""
    from kosty.providers.aws.services.nat.check_redundant_nat_gateways import check_redundant_nat_gateways
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_response("describe_nat_gateways", {"NatGateways": [
        {"NatGatewayId": "nat-1", "SubnetId": "subnet-a", "VpcId": "vpc-1", "CreateTime": OLD},
        {"NatGatewayId": "nat-2", "SubnetId": "subnet-b", "VpcId": "vpc-1", "CreateTime": NOW}]},
        {"Filters": [{"Name": "state", "Values": ["available"]}]})
    ec2.add_response("describe_subnets", {"Subnets": [
        {"SubnetId": "subnet-a", "AvailabilityZone": "us-east-1a"},
        {"SubnetId": "subnet-b", "AvailabilityZone": "us-east-1a"}]}, {"SubnetIds": ["subnet-a", "subnet-b"]})
    # the busiest gateway is kept (lot 22): nat-1 carries the traffic
    stub_metric_data(aws.stub("cloudwatch"), [("AWS/NATGateway", "BytesOutToDestination",
                                               [{"Name": "NatGatewayId", "Value": g}]) for g in ("nat-1", "nat-2")],
                     [[5e9], [1e6]], 86400, "Sum")
    with aws:
        findings = check_redundant_nat_gateways(session=aws.session, region=aws.region)
    assert [(f.resource_id, f.monthly_savings) for f in findings] == [("nat-2", 32.85)]


@pytest.mark.parametrize("model", ["anthropic.claude-sonnet-4-5-20250929-v1:0", "anthropic.claude-opus-4-1-v1:0",
                                   "anthropic.claude-3-7-sonnet-20250219-v1:0"])
def test_recent_premium_models_are_known(model):
    from kosty.providers.aws.services.bedrock.check_premium_model_sizing import premium_model
    assert premium_model(model)   # 3.13.1 (lot 77): by family, not a version list


@pytest.mark.parametrize("runtime", ["nodejs20.x", "python3.10", "dotnet8"])
def test_runtime_list_reviewed(runtime):
    from kosty.providers.aws.services.lambda_func.check_functions import DEPRECATED_RUNTIMES
    assert runtime in DEPRECATED_RUNTIMES
