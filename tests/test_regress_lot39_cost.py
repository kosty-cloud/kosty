"""Regression tests for lot 39 (3.13.1): cost findings of the 7th audit."""

from datetime import datetime, timedelta, timezone

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS, stub_ec2_network, stub_metric_data

OLD = datetime.now(timezone.utc) - timedelta(days=400)


def _clean(run):
    with collect_contained_errors("t", "us-east-1") as errors:
        out = run()
    assert errors.messages == []
    return out


# --------------------------------------------------------------------------
# 1. Metal sizes
# --------------------------------------------------------------------------

@pytest.mark.parametrize("instance_type,hourly", [
    ("m6a.metal", 0.0864 * 96),          # = m6a.48xlarge
    ("m5.metal", 0.096 * 48),            # = m5.24xlarge
    ("i3.metal", 0.156 * 32),            # = i3.16xlarge
    ("c7i.metal-24xl", 0.08925 * 48),    # = c7i.24xlarge
    ("m7i.metal-48xl", 0.1008 * 96),     # = m7i.48xlarge
])
def test_metal_sizes_are_priced_as_the_largest_size(instance_type, hourly):
    """Bug: `metal` / `metal-NNxl` had no size: priced as the largest size the
    table lists, often .large ($63/mo for an m6a.metal billed $6,055/mo)."""
    from kosty.providers.aws.services._pricing import ec2_monthly
    assert ec2_monthly(instance_type) == pytest.approx(hourly * 730, rel=0.02)


def test_metal_of_an_unknown_family_is_price_unknown():
    from kosty.providers.aws.services._pricing import ec2_monthly
    assert ec2_monthly("zz9.metal") == 0


# --------------------------------------------------------------------------
# 2. Downsizing saves the difference with the next real size
# --------------------------------------------------------------------------

@pytest.mark.parametrize("instance_type,target", [
    ("m5.16xlarge", "m5.12xlarge"), ("m5.24xlarge", "m5.16xlarge"), ("c5.12xlarge", "c5.9xlarge"),
    ("m6i.32xlarge", "m6i.24xlarge"), ("m5.4xlarge", "m5.2xlarge"), ("z1d.6xlarge", "z1d.3xlarge"),
])
def test_downsize_target_and_saving(instance_type, target):
    """Bug: "downsize to next smaller type" always claimed 50%; from 12xlarge up the
    next size saves 25-33% (m5.16xlarge -> 12xlarge: $1,121 claimed, $561 real)."""
    from kosty.providers.aws.services._pricing import downsize, ec2_monthly
    saving, to = downsize(instance_type, ec2_monthly)
    assert to == target
    assert saving == pytest.approx(ec2_monthly(instance_type) - ec2_monthly(target), abs=0.02)


def _ec2(check, instance_type, **extra):
    from kosty.providers.aws.services.ec2 import check_idle_instances, check_oversized_instances, check_security
    func = {"idle": check_idle_instances.check_idle_instances,
            "oversized": check_oversized_instances.check_oversized_instances,
            "imdsv1": check_security.check_imdsv1_oversized}[check]
    inst = {"InstanceId": "i-1", "InstanceType": instance_type, "LaunchTime": OLD,
            "State": {"Name": "running", "Code": 16}, "MetadataOptions": {"HttpTokens": "optional"}, **extra}
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_instances", {"Reservations": [{"Instances": [inst]}]},
                                 {"Filters": [{"Name": "instance-state-name", "Values": ["running"]}]})
    cw = aws.stub("cloudwatch")
    stub_metric_data(cw, [("AWS/EC2", "CPUUtilization", [{"Name": "InstanceId", "Value": "i-1"}])],
                     [[2.0, 3.0]], 3600, "Average")
    if check == "idle":
        stub_ec2_network(cw, ["i-1"])   # lot 135: ec2-002 also needs low network I/O
    cw.assert_no_pending_responses = lambda: None   # some checks skip the instance before querying
    with aws:
        return [(f.severity.name, f.monthly_savings, f.risk)
                for f in _clean(lambda: func(session=aws.session, region=aws.region))]


def test_ec2_003_text_names_the_target_size():
    [(_sev, saving, risk)] = _ec2("oversized", "m5.16xlarge")
    assert saving == pytest.approx(560.64, abs=0.02)
    assert "m5.12xlarge" in risk


def test_rds_downsize_saving_uses_the_next_class():
    from kosty.providers.aws.services._pricing import downsize, rds_monthly
    saving, to = downsize("db.r5.16xlarge", rds_monthly)
    assert to == "db.r5.12xlarge"
    assert saving == pytest.approx(rds_monthly("db.r5.16xlarge") - rds_monthly("db.r5.12xlarge"), abs=0.02)


# --------------------------------------------------------------------------
# 3. rds-001: connections and Multi-AZ
# --------------------------------------------------------------------------

def _rds_001(connections, multi_az=False):
    from kosty.providers.aws.services.rds.check_idle_instances import check_idle_instances
    db = {"DBInstanceIdentifier": "orders", "DBInstanceClass": "db.r5.4xlarge", "Engine": "mysql",
          "DBInstanceStatus": "available", "InstanceCreateTime": OLD, "MultiAZ": multi_az,
          "DBInstanceArn": f"arn:aws:rds:us-east-1:{ACCOUNT_ID}:db:orders"}
    aws = StubbedAWS()
    rds = aws.stub("rds")
    rds.add_response("describe_db_instances", {"DBInstances": [db]}, {})
    cw = aws.stub("cloudwatch")
    dims = [{"Name": "DBInstanceIdentifier", "Value": "orders"}]
    stub_metric_data(cw, [("AWS/RDS", "CPUUtilization", dims)], [[3.0, 4.0]], 3600, "Average")
    stub_metric_data(cw, [("AWS/RDS", "DatabaseConnections", dims)], [connections], 3600, "Maximum")
    if not max(connections):   # idle: its Blue/Green deployments are read (lot 163)
        rds.add_response("describe_blue_green_deployments", {"BlueGreenDeployments": []}, {})
    with aws:
        return [(f.monthly_savings, f.risk) for f in _clean(lambda: check_idle_instances(session=aws.session, region=aws.region))]


def test_rds_001_busy_database_with_low_cpu_is_not_idle():
    """Bug: under 5% CPU was "idle: its whole cost is the saving", connections never
    read: a production database with 240 connections at 3% CPU was reported."""
    assert _rds_001([240.0, 180.0]) == []


def test_rds_001_multi_az_costs_twice():
    """Bug: a Multi-AZ database was priced at its Single-AZ cost (half the bill)."""
    [(saving, _risk)] = _rds_001([0.0, 0.0], multi_az=True)
    from kosty.providers.aws.services._pricing import rds_monthly
    assert saving == pytest.approx(2 * rds_monthly("db.r5.4xlarge"), abs=0.02)


# --------------------------------------------------------------------------
# 4. ec2-013 GPU; Capacity Reservations; smallest sizes
# --------------------------------------------------------------------------

@pytest.mark.parametrize("instance_type", ["p4d.24xlarge", "g5.12xlarge", "inf2.48xlarge"])
def test_ec2_013_skips_gpu_instances(instance_type):
    """Bug: ec2-013 reported GPU instances CRITICAL "IMDSv1 + Oversized" on low CPU,
    which ec2-002 / ec2-003 no longer take as proof of anything."""
    assert _ec2("imdsv1", instance_type) == []


def test_capacity_reservation_note():
    """Bug: an instance in a Capacity Reservation was given its On-Demand saving:
    the reservation is billed whether used or not."""
    [(_sev, idle_saving, idle_risk)] = _ec2("idle", "m5.4xlarge", CapacityReservationId="cr-0123456789abcdef0")
    [(_sev, over_saving, over_risk)] = _ec2("oversized", "m5.4xlarge", CapacityReservationId="cr-0123456789abcdef0")
    assert idle_saving == 560.64 and "Capacity Reservation" in idle_risk
    assert over_saving == 0 and "Capacity Reservation" in over_risk


@pytest.mark.parametrize("instance_type,smallest", [
    ("d3.xlarge", True), ("d2.xlarge", True), ("d3en.xlarge", True), ("x1e.xlarge", True), ("x2iedn.xlarge", True),
    ("h1.2xlarge", True), ("x2iezn.2xlarge", True), ("x1.16xlarge", True), ("d3.2xlarge", False), ("x1.32xlarge", False),
])
def test_smallest_size_of_storage_and_memory_families(instance_type, smallest):
    """Bug: d2/d3/x1e/x2iedn start at xlarge, h1/x2iezn at 2xlarge, x1 at 16xlarge:
    their smallest size was told to "downsize to next smaller type"."""
    from kosty.providers.aws.services._pricing import is_smallest_size
    assert is_smallest_size(instance_type) is smallest


# --------------------------------------------------------------------------
# 5. sagemaker-001: variants scaled to zero
# --------------------------------------------------------------------------

def _sagemaker(live, config):
    from kosty.providers.aws.services.sagemaker.check_idle_endpoints import check_idle_endpoints
    arn = f"arn:aws:sagemaker:us-east-1:{ACCOUNT_ID}:endpoint/ep"
    aws = StubbedAWS()
    sm = aws.stub("sagemaker")
    sm.add_response("list_endpoints", {"Endpoints": [{"EndpointName": "ep", "EndpointArn": arn, "CreationTime": OLD,
                    "LastModifiedTime": OLD, "EndpointStatus": "InService"}]}, {"StatusEquals": "InService"})
    sm.add_response("describe_endpoint", {"EndpointName": "ep", "EndpointArn": arn, "EndpointConfigName": "cfg",
                    "EndpointStatus": "InService", "CreationTime": OLD, "LastModifiedTime": OLD,
                    "ProductionVariants": live}, {"EndpointName": "ep"})
    cw = aws.stub("cloudwatch")
    stub_metric_data(cw, [("AWS/SageMaker", "Invocations", [{"Name": "EndpointName", "Value": "ep"},
                     {"Name": "VariantName", "Value": v["VariantName"]}]) for v in live], [[] for _ in live], 86400, "Sum")
    sm.add_response("describe_endpoint_config", {
        "EndpointConfigName": "cfg", "EndpointConfigArn": f"arn:aws:sagemaker:us-east-1:{ACCOUNT_ID}:endpoint-config/cfg",
        "CreationTime": OLD, "ProductionVariants": config}, {"EndpointConfigName": "cfg"})
    with aws:
        return [(f.issue, f.risk) for f in _clean(lambda: check_idle_endpoints(session=aws.session, region=aws.region))]


def test_sagemaker_001_ignores_a_variant_scaled_to_zero():
    """Bug: a GPU variant at 0 instances next to a CPU variant at 1 made the endpoint
    "GPU instance billed 24/7"; only the ml.c5.large is billed."""
    [(issue, risk)] = _sagemaker(
        [{"VariantName": "gpu", "CurrentInstanceCount": 0}, {"VariantName": "cpu", "CurrentInstanceCount": 1}],
        [{"VariantName": "gpu", "ModelName": "m", "InitialInstanceCount": 1, "InstanceType": "ml.g5.12xlarge"},
         {"VariantName": "cpu", "ModelName": "m", "InitialInstanceCount": 1, "InstanceType": "ml.c5.large"}])
    assert "ml.g5.12xlarge" not in issue and "GPU" not in risk


def test_sagemaker_001_zero_instances_plus_serverless_is_idle_free():
    assert _sagemaker(
        [{"VariantName": "inst", "CurrentInstanceCount": 0},
         {"VariantName": "sls", "CurrentServerlessConfig": {"MemorySizeInMB": 2048, "MaxConcurrency": 5}}],
        [{"VariantName": "inst", "ModelName": "m", "InitialInstanceCount": 1, "InstanceType": "ml.g5.2xlarge"},
         {"VariantName": "sls", "ModelName": "m", "ServerlessConfig": {"MemorySizeInMB": 2048, "MaxConcurrency": 5}}]) == []
