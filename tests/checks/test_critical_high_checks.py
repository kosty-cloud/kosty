"""Positive and negative cases for the CRITICAL/HIGH checks that had no dedicated test.

Each case drives the real check through botocore Stubber (tests.aws_stubs):
``positive`` must yield exactly the expected resource, ``negative`` (the same
resource, configured safely) must yield nothing.
"""

import importlib
import json
from datetime import datetime, timedelta, timezone

import pytest
from botocore.stub import ANY

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS

NOW = datetime.now(timezone.utc)
OLD = NOW - timedelta(days=400)
LB = {"LoadBalancerName": "web", "Type": "application",
      "LoadBalancerArn": f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT_ID}:loadbalancer/app/web/abc"}
DB = {"DBInstanceIdentifier": "db1", "DBInstanceArn": f"arn:aws:rds:us-east-1:{ACCOUNT_ID}:db:db1"}


def _run(module, func, stubs, region="us-east-1", **kwargs):
    check = getattr(importlib.import_module(f"kosty.providers.aws.services.{module}"), func)
    aws = StubbedAWS(region=region)
    for service, op, response, params in stubs:
        if op is None:  # client created by the check but not expected to be called
            aws.stub(service)
        elif isinstance(response, str):  # client error code
            aws.stub(service).add_client_error(op, response, expected_params=params)
        else:
            aws.stub(service).add_response(op, response, params)
    with aws:
        return [f.resource_id for f in check(session=aws.session, region=region, **kwargs)]


def _rest_api(**extra):
    return {"items": [dict({"id": "a1", "name": "api"}, **extra)]}


def _vols(status, encrypted=False, **extra):
    return [("ec2", "describe_volumes", {"Volumes": [dict({"VolumeId": "vol-1", "Size": 10, "Encrypted": encrypted},
                                                          **extra)]},
             {"Filters": [{"Name": "status", "Values": [status]}, {"Name": "encrypted", "Values": ["false"]}]})]


CASES = {
    # check: (module, function, positive stubs, negative stubs, expected id)
    "aws-apigateway-002": ("apigateway.check_no_waf", "check_no_waf",
        [("apigateway", "get_rest_apis", _rest_api(), None),
         ("apigateway", "get_stages", {"item": [{"stageName": "prod"}]}, {"restApiId": "a1"})],
        [("apigateway", "get_rest_apis", _rest_api(), None),
         ("apigateway", "get_stages", {"item": [{"stageName": "prod", "webAclArn": "arn:aws:wafv2:x"}]},
          {"restApiId": "a1"})], None),
    "aws-apigateway-006": ("apigateway.check_private_api_no_policy", "check_private_api_no_policy",
        [("apigateway", "get_rest_apis", _rest_api(endpointConfiguration={"types": ["PRIVATE"]}), None)],
        [("apigateway", "get_rest_apis", _rest_api(endpointConfiguration={"types": ["PRIVATE"]},
                                                   policy='{"Statement": []}'), None)], None),
    "aws-cloudtrail-002": ("cloudtrail.check_no_log_validation", "check_no_log_validation",
        [("cloudtrail", "describe_trails", {"trailList": [{"Name": "t", "HomeRegion": "us-east-1",
                                                           "LogFileValidationEnabled": False}]}, None)],
        [("cloudtrail", "describe_trails", {"trailList": [{"Name": "t", "HomeRegion": "us-east-1",
                                                           "LogFileValidationEnabled": True}]}, None)], None),
    "aws-cloudwatch-001": ("cloudwatch.check_log_groups_without_retention", "check_log_groups_without_retention",
        [("logs", "describe_log_groups", {"logGroups": [{"logGroupName": "/app", "storedBytes": 1}]}, None)],
        [("logs", "describe_log_groups", {"logGroups": [{"logGroupName": "/app", "retentionInDays": 30}]}, None)],
        None),
    "aws-ebs-003": ("ebs.check_unencrypted_orphan", "check_unencrypted_orphan", _vols("available"), None, "vol-1"),
    "aws-ebs-004": ("ebs.check_unencrypted_in_use", "check_unencrypted_in_use",
                    _vols("in-use", Attachments=[{"InstanceId": "i-1"}]), None, "vol-1"),
    # RestorableByUserIds=['all']: AWS returns only the public snapshots
    "aws-ebs-005": ("ebs.check_public_snapshots", "check_public_snapshots",
        [("ec2", "describe_snapshots", {"Snapshots": [{"SnapshotId": "snap-1"}]},
          {"OwnerIds": [ACCOUNT_ID], "RestorableByUserIds": ["all"]}),
         # no snapshot Block Public Access in the region: the public snapshot stays public
         ("ec2", "get_snapshot_block_public_access_state", {"State": "unblocked"}, None)],
        [("ec2", "describe_snapshots", {"Snapshots": []},
          {"OwnerIds": [ACCOUNT_ID], "RestorableByUserIds": ["all"]})], "snap-1"),
    "aws-ecs-001": ("ecs.check_privileged_tasks", "check_privileged_tasks",
        [("ecs", "list_task_definition_families", {"families": ["web"]}, {"status": "ACTIVE"}),
         ("ecs", "list_clusters", {"clusterArns": []}, None),   # no service runs an older revision
         ("ecs", "describe_task_definition", {"taskDefinition": {"family": "web", "containerDefinitions": [
             {"name": "c", "privileged": True}]}}, {"taskDefinition": "web"})],
        [("ecs", "list_task_definition_families", {"families": ["web"]}, {"status": "ACTIVE"}),
         ("ecs", "list_clusters", {"clusterArns": []}, None),   # no service runs an older revision
         ("ecs", "describe_task_definition", {"taskDefinition": {"family": "web", "containerDefinitions": [
             {"name": "c", "privileged": False}]}}, {"taskDefinition": "web"})], None),
    "aws-iam-002": ("iam.check_root_access_keys", "check_root_access_keys",
        [("iam", "get_account_summary", {"SummaryMap": {"AccountAccessKeysPresent": 1}}, None)],
        [("iam", "get_account_summary", {"SummaryMap": {"AccountAccessKeysPresent": 0}}, None)], None),
    "aws-iam-003": ("iam.check_root_mfa", "check_root_mfa",
        [("iam", "get_account_summary", {"SummaryMap": {"AccountMFAEnabled": 0}}, None)],
        [("iam", "get_account_summary", {"SummaryMap": {"AccountMFAEnabled": 1}}, None)], None),
    "aws-lb-002": ("lb.check_load_balancers", "check_http_without_redirect",
        [("elbv2", "describe_load_balancers", {"LoadBalancers": [LB]}, None),
         ("elbv2", "describe_listeners", {"Listeners": [{"Protocol": "HTTP", "Port": 80, "DefaultActions": [
             {"Type": "forward"}]}]}, {"LoadBalancerArn": LB["LoadBalancerArn"]}),
         ("elb", "describe_load_balancers", {"LoadBalancerDescriptions": []}, None)],
        [("elbv2", "describe_load_balancers", {"LoadBalancers": [LB]}, None),
         ("elbv2", "describe_listeners", {"Listeners": [{"Protocol": "HTTP", "Port": 80, "DefaultActions": [
             {"Type": "redirect", "RedirectConfig": {"Protocol": "HTTPS", "StatusCode": "HTTP_301"}}]}]},
          {"LoadBalancerArn": LB["LoadBalancerArn"]}),
         ("elb", "describe_load_balancers", {"LoadBalancerDescriptions": []}, None)], "web"),
    "aws-rds-009": ("rds.check_unencrypted_storage", "check_unencrypted_storage",
        [("rds", "describe_db_instances", {"DBInstances": [dict(DB, StorageEncrypted=False)]}, None)],
        [("rds", "describe_db_instances", {"DBInstances": [dict(DB, StorageEncrypted=True)]}, None)], "db1"),
    "aws-rds-010": ("rds.check_default_username", "check_default_username",
        [("rds", "describe_db_instances", {"DBInstances": [dict(DB, MasterUsername="admin")]}, None)],
        [("rds", "describe_db_instances", {"DBInstances": [dict(DB, MasterUsername="app_owner_7")]}, None)], "db1"),
    "aws-s3-013": ("s3.check_data_protection", "check_no_account_public_access_block",
        [("s3control", "get_public_access_block", {"PublicAccessBlockConfiguration": {
            "BlockPublicAcls": True, "IgnorePublicAcls": False, "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True}}, {"AccountId": ACCOUNT_ID})],
        [("s3control", "get_public_access_block", {"PublicAccessBlockConfiguration": {
            "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True}}, {"AccountId": ACCOUNT_ID})], None),
    "aws-sagemaker-006": ("sagemaker.check_notebook_direct_internet", "check_notebook_direct_internet",
        [("sagemaker", "list_notebook_instances", {"NotebookInstances": [{
            "NotebookInstanceName": "nb", "NotebookInstanceArn": "arn:aws:sagemaker:us-east-1:1:notebook-instance/nb"}]},
          None),
         ("sagemaker", "describe_notebook_instance", {"DirectInternetAccess": "Enabled"},
          {"NotebookInstanceName": "nb"})],
        [("sagemaker", "list_notebook_instances", {"NotebookInstances": [{
            "NotebookInstanceName": "nb", "NotebookInstanceArn": "arn:aws:sagemaker:us-east-1:1:notebook-instance/nb"}]},
          None),
         ("sagemaker", "describe_notebook_instance", {"DirectInternetAccess": "Disabled"},
          {"NotebookInstanceName": "nb"})], "nb"),
    "aws-sg-005": ("sg.check_sg_advanced", "check_wide_cidr_rules",
        [("ec2", "describe_security_groups", {"SecurityGroups": [{"GroupId": "sg-1", "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]}]}, None)],
        [("ec2", "describe_security_groups", {"SecurityGroups": [{"GroupId": "sg-1", "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "10.1.2.0/24"}]}]}]},
          None)], "sg-1"),
    "aws-vpc-001": ("vpc.check_no_flow_logs", "check_no_flow_logs",
        [("ec2", "describe_vpcs", {"Vpcs": [{"VpcId": "vpc-1"}]}, None),
         ("ec2", "describe_flow_logs", {"FlowLogs": []}, None)],
        [("ec2", "describe_vpcs", {"Vpcs": [{"VpcId": "vpc-1"}]}, None),
         ("ec2", "describe_flow_logs", {"FlowLogs": [{"ResourceId": "vpc-1"}]}, None)], "vpc-1"),
}


def _negative_volumes(status):
    return [("ec2", "describe_volumes", {"Volumes": []},
             {"Filters": [{"Name": "status", "Values": [status]}, {"Name": "encrypted", "Values": ["false"]}]})]


CASES["aws-ebs-003"] = CASES["aws-ebs-003"][:3] + (_negative_volumes("available"), "vol-1")
CASES["aws-ebs-004"] = CASES["aws-ebs-004"][:3] + (_negative_volumes("in-use"), "vol-1")


@pytest.mark.parametrize("check_id", sorted(CASES))
def test_positive_case_is_flagged(check_id):
    module, func, positive, _, expected = CASES[check_id]
    found = _run(module, func, positive)
    assert len(found) == 1
    if expected:
        assert found == [expected]


@pytest.mark.parametrize("check_id", sorted(CASES))
def test_negative_case_is_clean(check_id):
    module, func, _, negative, _ = CASES[check_id]
    assert _run(module, func, negative) == []


# --------------------------------------------------------------------------
# checks needing CloudWatch / more context
# --------------------------------------------------------------------------

def _nat(bytes_out):
    return _run("nat.check_unused_nat_gateways", "check_unused_nat_gateways", [
        ("ec2", "describe_nat_gateways", {"NatGateways": [{"NatGatewayId": "nat-1"}]},
         {"Filters": [{"Name": "state", "Values": ["available"]}]}),
        ("cloudwatch", "get_metric_data", {"MetricDataResults": [{"Id": "q0", "Values": [bytes_out]}]}, ANY_METRIC),
    ])


ANY_METRIC = {"MetricDataQueries": ANY, "StartTime": ANY, "EndTime": ANY}


def test_nat_001_unused_and_used():
    assert _nat(0.0) == ["nat-1"]
    assert _nat(5e6) == []


def _imds_oversized(tokens, cpu, endpoint="enabled"):
    return _run("ec2.check_security", "check_imdsv1_oversized", [
        ("ec2", "describe_instances", {"Reservations": [{"Instances": [{
            "InstanceId": "i-1", "MetadataOptions": {"HttpTokens": tokens, "HttpEndpoint": endpoint}}]}]},
         {"Filters": [{"Name": "instance-state-name", "Values": ["running"]}]}),
    ] + ([("cloudwatch", "get_metric_data", {"MetricDataResults": [{"Id": "q0", "Values": [cpu]}]}, ANY_METRIC)]
         if tokens == "optional" and endpoint == "enabled" else [("cloudwatch", None, None, None)]))


def test_ec2_013_imdsv1_and_oversized():
    assert _imds_oversized("optional", 3.0) == ["i-1"]
    assert _imds_oversized("required", 3.0) == []
    assert _imds_oversized("optional", 3.0, endpoint="disabled") == []
    assert _imds_oversized("optional", 80.0) == []


def _training_job(detail):
    job = {"TrainingJobName": "job", "TrainingJobArn": "arn:aws:sagemaker:us-east-1:1:training-job/job",
           "CreationTime": NOW, "TrainingJobStatus": "Completed"}
    full = dict({"TrainingJobName": "job", "TrainingJobArn": job["TrainingJobArn"], "CreationTime": NOW,
                 "TrainingJobStatus": "Completed", "SecondaryStatus": "Completed",
                 "AlgorithmSpecification": {"TrainingInputMode": "File", "TrainingImage": "img"},
                 "ResourceConfig": {"InstanceCount": 1, "VolumeSizeInGB": 10, "InstanceType": "ml.p3.2xlarge"},
                 "StoppingCondition": {"MaxRuntimeInSeconds": 86400}, "ModelArtifacts": {"S3ModelArtifacts": "s3://b/k"},
                 "RoleArn": "arn:aws:iam::123456789012:role/r"}, **detail)
    return _run("sagemaker.check_no_checkpointing", "check_no_checkpointing", [
        ("sagemaker", "list_training_jobs", {"TrainingJobSummaries": [job]},
         {"CreationTimeAfter": ANY, "StatusEquals": "Completed", "SortBy": "CreationTime", "SortOrder": "Descending"}),
        ("sagemaker", "describe_training_job", full, {"TrainingJobName": "job"}),
    ])


def test_sagemaker_004_spot_without_checkpoint():
    assert _training_job({"EnableManagedSpotTraining": True}) == ["job"]
    assert _training_job({"EnableManagedSpotTraining": True, "CheckpointConfig": {"S3Uri": "s3://b/ckpt"}}) == []
    assert _training_job({"EnableManagedSpotTraining": False}) == []


def _waf(rules):
    acl = {"Name": "a", "Id": "id-a", "Description": "d", "LockToken": "t",
           "ARN": f"arn:aws:wafv2:eu-west-1:{ACCOUNT_ID}:regional/webacl/a/id-a"}
    web_acl = {"Name": "a", "Id": "id-a", "ARN": acl["ARN"], "DefaultAction": {"Allow": {}}, "Rules": rules,
               "VisibilityConfig": {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": "m"}}
    return _run("waf.check_missing_managed_rules", "check_missing_managed_rules", [
        ("wafv2", "list_web_acls", {"WebACLs": [acl]}, {"Scope": "REGIONAL"}),
        ("wafv2", "get_web_acl", {"WebACL": web_acl, "LockToken": "t"}, {"Name": "a", "Scope": "REGIONAL", "Id": "id-a"}),
    ], region="eu-west-1", primary_region="us-east-1")


def _managed(name, priority):
    return {"Name": name, "Priority": priority, "OverrideAction": {"None": {}},
            "Statement": {"ManagedRuleGroupStatement": {"VendorName": "AWS", "Name": name}},
            "VisibilityConfig": {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": name}}


def test_waf_002_missing_managed_rules():
    assert len(_waf([])) == 4  # one finding per missing group
    complete = [_managed(n, i) for i, n in enumerate(["AWSManagedRulesCommonRuleSet",
                                                      "AWSManagedRulesAmazonIpReputationList",
                                                      "AWSManagedRulesSQLiRuleSet",
                                                      "AWSManagedRulesKnownBadInputsRuleSet"])]
    assert _waf(complete) == []


def _training_bucket(policy, public=False):
    usage = [("cloudwatch", "list_metrics", {"Metrics": [{"Namespace": "AWS/Bedrock", "MetricName": "Invocations",
                                                          "Dimensions": []}]}, {"Namespace": "AWS/Bedrock"})]
    # the account's Block Public Access is read for a public policy only
    pab = [("s3control", "get_public_access_block", "NoSuchPublicAccessBlockConfiguration",
            {"AccountId": ACCOUNT_ID})] if public else []
    return _run("bedrock.check_cross_account_model_access", "check_cross_account_model_access", usage + pab + [
        ("bedrock", "list_custom_models", {"modelSummaries": [{
            "modelArn": "arn:aws:bedrock:us-east-1:1:custom-model/m", "modelName": "m", "creationTime": NOW,
            "baseModelArn": "arn:aws:bedrock:us-east-1::foundation-model/x", "baseModelName": "x"}]}, None),
        ("bedrock", "get_custom_model", {"modelArn": "arn:aws:bedrock:us-east-1:1:custom-model/m", "modelName": "m",
                                         "creationTime": NOW, "trainingDataConfig": {"s3Uri": "s3://train-data/x"}},
         {"modelIdentifier": "m"}),
        ("s3", "get_bucket_policy", {"Policy": json.dumps(policy)}, {"Bucket": "train-data"}),
    ] + ([("s3", "get_public_access_block", "NoSuchPublicAccessBlockConfiguration",   # no bucket BPA either
           {"Bucket": "train-data"})] if public else []))


def test_bedrock_010_training_bucket_open_to_everyone():
    open_policy = {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*"}]}
    assert _training_bucket(open_policy, public=True) == ["train-data"]
    scoped = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
                             "Action": "s3:GetObject", "Resource": "*"}]}
    assert _training_bucket(scoped) == []
