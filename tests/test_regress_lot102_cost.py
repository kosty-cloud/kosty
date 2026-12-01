"""Regression tests for lot 102 (3.13.1, 27th audit): cost findings."""

from unittest.mock import MagicMock, patch

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.test_regress_lot99_cost import _lb001


def test_unavailable_target_health_is_not_idle():
    """Bug: a target in `unavailable` (Elb.InternalError) was "No registered targets", $16.43."""
    assert _lb001([{"Target": {"Id": "i-1"}, "TargetHealth": {"State": "unavailable", "Reason": "Elb.InternalError"}}]) == []


def test_authenticate_then_fixed_response_is_served():
    assert _lb001([], listeners=[{"DefaultActions": [{"Type": "authenticate-oidc"}, {"Type": "fixed-response"}]}]) == []


@pytest.mark.parametrize("tags,label", [
    ([{"Key": "aws:autoscaling:groupName", "Value": "asg"}, {"Key": "eks:nodegroup-name", "Value": "ng"}], "EKS node group ng"),
    ([{"Key": "aws:autoscaling:groupName", "Value": "asg"}, {"Key": "elasticbeanstalk:environment-name", "Value": "env"}],
     "Elastic Beanstalk environment env"),
    ([{"Key": "karpenter.sh/nodepool", "Value": "default"}], "Karpenter node pool default"),
    ([{"Key": "eks:kubernetes-node-pool-name", "Value": "general"}], "EKS Auto Mode node pool general"),
    ([{"Key": "aws:ec2spot:fleet-request-id", "Value": "sfr-1"}], "Spot Fleet sfr-1"),
    ([{"Key": "aws:ec2:fleet-id", "Value": "fleet-1"}], "EC2 Fleet fleet-1"),
    ([{"Key": "aws:elasticmapreduce:job-flow-id", "Value": "j-1"}], "EMR cluster j-1"),
])
def test_managed_by_most_specific_service(tags, label):
    """Bug (lot 99): EKS / Beanstalk instances also carry the ASG tag, checked first."""
    from kosty.providers.aws.services._pricing import managed_by_note
    assert f"managed by {label}:" in managed_by_note({"Tags": tags}, "x")


def test_stopped_and_accelerated_instances_use_the_note():
    """Behaviour (lot 105 replaced a source search): ec2-001 and ec2-002's GPU branch."""
    from kosty.providers.aws.services.ec2.check_stopped_instances import check_stopped_instances
    from tests.test_config_honoring import _ec2_stopped_session
    from tests.test_regress_lot39_cost import _ec2
    session = _ec2_stopped_session(30)
    ec2 = session.client("ec2")
    ec2.describe_instances.return_value["Reservations"][0]["Instances"][0]["Tags"] = [
        {"Key": "aws:autoscaling:groupName", "Value": "web"}]
    [finding] = check_stopped_instances(session, "us-east-1")
    assert "managed by Auto Scaling group web: a stopped instance may be in its warm pool" in finding.risk
    [(_sev, _saving, risk)] = _ec2("idle", "g5.xlarge", Tags=[{"Key": "aws:autoscaling:groupName", "Value": "web"}])
    assert "managed by Auto Scaling group web: lower its desired capacity" in risk


@pytest.mark.parametrize("extra", [{"ReplicaMode": "mounted", "Engine": "oracle-ee"},
                                   {"ReadReplicaSourceDBInstanceIdentifier": "arn:aws:rds:eu-west-1:1:db:p"}])
def test_rds002_skips_dr_replicas(extra):
    """Skipped before any orderable / metric call (lot 108: the test passed with
    the skip removed, metrics were patched empty)."""
    from kosty.providers.aws.services.rds.check_oversized_instances import check_oversized_instances
    from tests.aws_stubs import ACCOUNT_ID, StubbedAWS
    from tests.test_regress_lot44_cost import OLD, _clean, _rds_002
    db = dict({"DBInstanceIdentifier": "dr", "DBInstanceClass": "db.r5.4xlarge", "Engine": "mysql",
               "EngineVersion": "1", "DBInstanceStatus": "available", "InstanceCreateTime": OLD, "MultiAZ": False,
               "DBInstanceArn": f"arn:aws:rds:us-east-1:{ACCOUNT_ID}:db:dr"}, **extra)
    aws = StubbedAWS()
    aws.stub("rds").add_response("describe_db_instances", {"DBInstances": [db]}, {})
    aws.stub("cloudwatch")   # no response: any call fails the check
    with aws:
        assert _clean(lambda: check_oversized_instances(session=aws.session, region=aws.region)) == []
    # the same primary instance is downsized: the skip is what keeps the replica
    assert _rds_002("db.r5.4xlarge", "mysql", ["db.r5.2xlarge", "db.r5.4xlarge"])


def test_rds003_multi_az_text():
    import importlib
    from datetime import datetime, timezone
    from tests.test_regress_lot90_cost import _db
    mod = importlib.import_module("kosty.providers.aws.services.rds.check_unused_read_replicas")
    replica = _db("r", MultiAZ=True, ReadReplicaSourceDBInstanceIdentifier="p",
                  InstanceCreateTime=datetime(2025, 1, 1, tzinfo=timezone.utc))
    with patch.object(mod, "iter_items", return_value=iter([replica])), patch.object(mod, "get_account_id", return_value="1"), \
            patch.object(mod, "metric_values", return_value={"r": [0.0]}):
        with collect_contained_errors("aws-rds-003", "us-east-1"):
            [finding] = mod.check_unused_read_replicas(session=MagicMock(), region="us-east-1")
    assert "(Multi-AZ: both instances)" in finding.risk


def test_sagemaker_serverless_provisioned_label():
    import importlib
    from datetime import datetime, timezone
    mod = importlib.import_module("kosty.providers.aws.services.sagemaker.check_idle_endpoints")
    sm = MagicMock()
    sm.describe_endpoint.return_value = {"EndpointName": "e", "EndpointConfigName": "c",
                                         "ProductionVariants": [{"VariantName": "v", "CurrentInstanceCount": 1}]}
    sm.describe_endpoint_config.return_value = {"ProductionVariants": [
        {"VariantName": "v", "ServerlessConfig": {"MemorySizeInMB": 2048, "MaxConcurrency": 5,
                                                  "ProvisionedConcurrency": 2}}]}
    sm.get_paginator.return_value.paginate.return_value = [{"Endpoints": [
        {"EndpointName": "e", "EndpointArn": "arn:aws:sagemaker:us-east-1:1:endpoint/e",
         "CreationTime": datetime(2025, 1, 1, tzinfo=timezone.utc)}]}]
    session = MagicMock()
    session.client.return_value = sm
    with patch.object(mod, "get_account_id", return_value="1"), \
            patch.object(mod, "metric_values", return_value={("e", "v"): [0.0]}):
        with collect_contained_errors("aws-sagemaker-001", "us-east-1"):
            [finding] = mod.check_idle_endpoints(session=session, region="us-east-1")
    assert "serverless (provisioned concurrency)" in finding.issue
