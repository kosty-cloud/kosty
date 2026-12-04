"""Regression tests for lot 135 (3.13.1, 33rd audit): cost findings.

1. ec2-002 called an instance idle from its CPU alone: a NAT / proxy / VPN /
   bastion instance moving gigabytes a day at 1-2% CPU was HIGH "its whole cost
   is saved". It also needs network I/O (NetworkIn + NetworkOut) of 5 MB a day
   or less (Trusted Advisor's "Low utilization Amazon EC2 instances" rule).
2. lb-003 called an NLB underutilized from new flows and bytes: a database pool
   or MQTT clients keep a few flows open all week (ActiveFlowCount).
3. ebs-007 advised "smaller volume or downgrade type": an EBS volume cannot
   shrink, and st1 / sc1 cannot be boot volumes.
4. ec2-003 told an a1.metal to "downsize to a smaller type (price unknown)".
5. cloudwatch-003 reported SageMaker's /aws/sagemaker/... metrics as custom.
6. sagemaker-003 told a training job on a training plan to use Spot.
"""

from datetime import datetime, timedelta, timezone

import pytest
from botocore.stub import ANY

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS, stub_metric_data

OLD = datetime.now(timezone.utc) - timedelta(days=400)
NOW = datetime.now(timezone.utc)


def _metric_data(cw, queries, values, period, stat, failed=()):
    """GetMetricData answer pinning *queries*; the indexes in *failed* answer InternalError."""
    metric_queries = [{"Id": f"q{i}", "MetricStat": {
        "Metric": {"Namespace": ns, "MetricName": name, "Dimensions": dims},
        "Period": period, "Stat": stat}, "ReturnData": True} for i, (ns, name, dims) in enumerate(queries)]
    results = [{"Id": f"q{i}", "Values": list(v), "StatusCode": "InternalError" if i in failed else "Complete"}
               for i, v in enumerate(values)]
    cw.add_response("get_metric_data", {"MetricDataResults": results},
                    {"MetricDataQueries": metric_queries, "StartTime": ANY, "EndTime": ANY})


# --------------------------------------------------------------------------
# 1. ec2-002: low CPU and low network
# --------------------------------------------------------------------------

EC2_DIMS = [{"Name": "InstanceId", "Value": "i-1"}]


def _ec2_002(network_in, network_out, cpu=1.5, failed=(), **kwargs):
    from kosty.providers.aws.services.ec2.check_idle_instances import check_idle_instances
    inst = {"InstanceId": "i-1", "InstanceType": "m5.large", "LaunchTime": OLD,
            "State": {"Name": "running", "Code": 16}}
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_instances", {"Reservations": [{"Instances": [inst]}]},
                                 {"Filters": [{"Name": "instance-state-name", "Values": ["running"]}]})
    cw = aws.stub("cloudwatch")
    stub_metric_data(cw, [("AWS/EC2", "CPUUtilization", EC2_DIMS)], [[cpu] * 24], 3600, "Average")
    if network_in is not None:
        _metric_data(cw, [("AWS/EC2", m, EC2_DIMS) for m in ("NetworkIn", "NetworkOut")],
                     [network_in, network_out], 86400, "Sum", failed)
    with aws, collect_contained_errors("t", "us-east-1") as errors:
        findings = check_idle_instances(session=aws.session, region=aws.region, **kwargs)
    return findings, errors.messages


def test_low_cpu_instance_moving_data_is_not_idle():
    """Bug: a NAT instance moving 25 GB a day at 1.5% CPU was HIGH "Idle: its whole
    cost is saved if stopped or terminated" ($70.08 for an m5.large)."""
    assert _ec2_002([25e9] * 7, [25e9] * 7) == ([], [])


def test_low_cpu_instance_without_traffic_is_still_idle():
    [finding], errors = _ec2_002([1e5] * 7, [1e5] * 7)
    assert (finding.resource_id, finding.monthly_savings, errors) == ("i-1", 70.08, [])
    assert finding.details["network_bytes_per_day"] == 200000
    assert finding.issue == "Idle (1.5% CPU over 7 days, m5.large)"


@pytest.mark.parametrize("extra,flagged", [(0, True), (1, False)])
def test_idle_limit_is_5_mb_a_day_in_and_out(extra, flagged):
    """5 MB a day or less (Trusted Advisor), NetworkIn + NetworkOut together."""
    findings, errors = _ec2_002([2.5e6] * 6 + [2.5e6 + extra], [2.5e6] * 7)
    assert (bool(findings), errors) == (flagged, [])


@pytest.mark.parametrize("network_in,network_out", [([6e6] * 7, [0.0] * 7), ([0.0] * 7, [6e6] * 7)])
def test_either_direction_counts(network_in, network_out):
    assert _ec2_002(network_in, network_out) == ([], [])


def test_idle_limit_follows_the_window():
    """4 MB a day over 14 days is idle; the same 56 MB over 7 days is not."""
    findings, _errors = _ec2_002([2e6] * 14, [2e6] * 14, days=14)
    assert [f.resource_id for f in findings] == ["i-1"]
    assert _ec2_002([4e6] * 7, [4e6] * 7)[0] == []


def test_no_network_datapoint_is_no_traffic():
    [finding], errors = _ec2_002([], [])
    assert (finding.details["network_bytes_per_day"], errors) == (0, [])


@pytest.mark.parametrize("failed", [(0,), (1,)])
def test_unknown_network_is_not_reported(failed):
    findings, errors = _ec2_002([0.0] * 7, [0.0] * 7, failed=failed)
    assert findings == []
    assert len(errors) == 1 and "InternalError" in errors[0]


@pytest.mark.parametrize("cpu", [40.0, 5.0])
def test_busy_cpu_reads_no_network(cpu):
    """The network is read only for the low-CPU instances, below 5% (no stub: no call)."""
    assert _ec2_002(None, None, cpu=cpu) == ([], [])


# --------------------------------------------------------------------------
# 2. lb-003: NLB flows held open
# --------------------------------------------------------------------------

NLB_ARN = f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT_ID}:loadbalancer/net/pg/abc"
NLB_DIMS = [{"Name": "LoadBalancer", "Value": "net/pg/abc"}]


def _lb_003(flows, zones=1, failed=(), new_flows=8.0, lb_type="network", days=7):
    from kosty.providers.aws.services.lb.check_lb_advanced import check_underutilized_lbs
    lb = {"LoadBalancerArn": NLB_ARN, "LoadBalancerName": "pg", "Type": lb_type, "CreatedTime": OLD}
    if zones is not None:
        lb["AvailabilityZones"] = [{"ZoneName": f"us-east-1{z}"} for z in "abcdef"[:zones]]
    aws = StubbedAWS()
    aws.stub("elbv2").add_response("describe_load_balancers", {"LoadBalancers": [lb]})
    cw = aws.stub("cloudwatch")
    stub_metric_data(cw, [("AWS/NetworkELB", m, NLB_DIMS) for m in ("NewFlowCount", "ProcessedBytes")],
                     [[new_flows], [3e8]], 86400, "Sum")
    if flows is not None:
        _metric_data(cw, [("AWS/NetworkELB", "ActiveFlowCount", NLB_DIMS)], [flows], 86400, "Maximum", failed)
    with aws, collect_contained_errors("t", "us-east-1") as errors:
        findings = check_underutilized_lbs(session=aws.session, region=aws.region, days=days)
    return [(f.resource_id, f.issue, f.monthly_savings) for f in findings], errors.messages


def test_nlb_with_persistent_flows_is_not_underutilized():
    """Bug: an NLB in front of a database pool (8 new flows in 7 days, flows open
    all week) was "Underutilized (8 new flows in 7 days)" at $16.43."""
    assert _lb_003([8.0] * 7) == ([], [])


def test_nlb_without_flows_is_still_underutilized():
    assert _lb_003([0.0] * 7) == ([("pg", "Underutilized (8 new flows in 7 days)", 16.43)], [])


@pytest.mark.parametrize("maxima,flagged", [
    ([1.0] * 7, False),                         # a flow open every day
    ([1.0] * 5 + [0.0] * 2, False),             # every working day
    ([1.0] * 4 + [0.0] * 3, False),             # at least half of the days
    ([1.0] * 3 + [0.0] * 4, True),
    ([50.0] + [0.0] * 6, True),                 # one busy day only
    ([0.99] * 7, True),
])
def test_flows_open_on_at_least_half_of_the_days(maxima, flagged):
    """Review: the daily Maximum of ActiveFlowCount does not depend on how many
    nodes report (an Average times the zones assumed one node per zone)."""
    findings, errors = _lb_003(maxima)
    assert (bool(findings), errors) == (flagged, [])


@pytest.mark.parametrize("zones", [None, 0, 1, 6])
def test_zones_do_not_matter(zones):
    assert _lb_003([1.0] * 7, zones=zones)[0] == []


def test_no_flow_datapoint_is_no_flow():
    assert _lb_003([])[0] == [("pg", "Underutilized (8 new flows in 7 days)", 16.43)]


def test_unknown_flows_are_not_reported():
    findings, errors = _lb_003([0.0] * 7, failed=(0,))
    assert findings == []
    assert len(errors) == 1 and "InternalError" in errors[0]


@pytest.mark.parametrize("new_flows", [5000.0, 100.0])
def test_busy_nlb_reads_no_flows(new_flows):
    """ActiveFlowCount only for the NLBs the counters call quiet, under 100 new
    flows (no stub: no call)."""
    assert _lb_003(None, new_flows=new_flows) == ([], [])


def test_nlb_with_99_new_flows_is_quiet():
    assert _lb_003([0.0] * 7, new_flows=99.0)[0] == [("pg", "Underutilized (99 new flows in 7 days)", 16.43)]


# --------------------------------------------------------------------------
# 3. ebs-007: advice that can be followed
# --------------------------------------------------------------------------

def _ebs_007(volume_type, size):
    from kosty.providers.aws.services.ebs.check_low_io_volumes import check_low_io_volumes
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_volumes", {"Volumes": [
        {"VolumeId": "vol-1", "Size": size, "VolumeType": volume_type}]},
        {"Filters": [{"Name": "status", "Values": ["in-use"]}]})
    dims = [{"Name": "VolumeId", "Value": "vol-1"}]
    stub_metric_data(aws.stub("cloudwatch"), [("AWS/EBS", m, dims) for m in ("VolumeReadOps", "VolumeWriteOps")],
                     [[10.0], [10.0]], 3600, "Sum")
    with aws:
        [finding] = check_low_io_volumes(session=aws.session, region=aws.region)
    return finding.risk


@pytest.mark.parametrize("volume_type,size,hdd", [
    ("gp3", 500, True), ("gp2", 125, True), ("io2", 124, False), ("gp3", 8, False),
    ("sc1", 500, False), ("st1", 500, False)])
def test_ebs_007_advice_is_possible(volume_type, size, hdd):
    """Bug: "Oversized — consider smaller volume or downgrade type": an EBS volume
    cannot shrink (a snapshot restores at its size or larger), st1 / sc1 start at
    125 GiB and cannot be boot volumes."""
    risk = _ebs_007(volume_type, size)
    assert "smaller volume or downgrade" not in risk and "Oversized" not in risk
    assert risk.startswith("Little I/O: check its data is still needed. An EBS volume cannot shrink")
    assert "copy the data to a new, smaller volume" in risk
    assert ("sc1 / st1 (HDD), except a boot volume" in risk) is hdd
    assert risk.endswith(". Volume of a stopped instance: see ec2-001")


def test_ebs_007_volume_without_size_gets_no_hdd_advice():
    from kosty.providers.aws.services.ebs.check_low_io_volumes import _low_io_advice
    assert "HDD" not in _low_io_advice({"VolumeId": "vol-1"})


# --------------------------------------------------------------------------
# 4. ec2-003: a1.metal names its smaller size
# --------------------------------------------------------------------------

def test_a1_metal_downsizes_to_a1_2xlarge():
    """Bug: a1.metal (= a1.4xlarge, 16 vCPU) had no size in the metal table:
    "downsize to a smaller type (price unknown)", with no target."""
    from kosty.providers.aws.services._pricing import next_smaller_size
    assert next_smaller_size("a1.metal") == "a1.2xlarge"
    from tests.test_regress_lot39_cost import _ec2
    [(_severity, _saving, risk)] = _ec2("oversized", "a1.metal")
    assert risk.startswith("Low CPU — downsize to a1.2xlarge")


# --------------------------------------------------------------------------
# 5. cloudwatch-003: SageMaker's own namespaces
# --------------------------------------------------------------------------

def test_cloudwatch_003_skips_metrics_published_by_aws_services():
    """Bug: SageMaker publishes endpoint and job instance metrics to
    /aws/sagemaker/Endpoints, /aws/sagemaker/TrainingJobs ...: they were reported as
    custom metrics to stop publishing ($0.30 each)."""
    from kosty.providers.aws.services.cloudwatch.check_unused_custom_metrics import check_unused_custom_metrics
    aws = StubbedAWS()
    cw = aws.stub("cloudwatch")
    cw.add_response("describe_alarms", {"MetricAlarms": []})
    cw.add_response("list_metrics", {"Metrics": [
        {"Namespace": "/aws/sagemaker/Endpoints", "MetricName": "CPUUtilization", "Dimensions": []},
        {"Namespace": "/aws/sagemaker/TrainingJobs", "MetricName": "GPUUtilization", "Dimensions": []},
        {"Namespace": "AWS/EC2", "MetricName": "CPUUtilization", "Dimensions": []},
        {"Namespace": "CWAgent", "MetricName": "mem_used_percent", "Dimensions": []},
        {"Namespace": "aws/custom", "MetricName": "Mine", "Dimensions": []},
        {"Namespace": "/myapp/jobs", "MetricName": "Done", "Dimensions": []},
    ]})
    with aws:
        findings = check_unused_custom_metrics(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["CWAgent/mem_used_percent", "aws/custom/Mine", "/myapp/jobs/Done"]


# --------------------------------------------------------------------------
# 6. sagemaker-003: training plans
# --------------------------------------------------------------------------

@pytest.mark.parametrize("plan,flagged", [
    ("arn:aws:sagemaker:us-east-1:123456789012:training-plan/p1", False), (None, True)])
def test_sagemaker_003_training_plan_is_not_told_to_use_spot(plan, flagged):
    """Bug: a job running on a training plan (Reserved Capacity paid upfront, no
    cancellation) was told "Up to 90% savings with managed Spot training"."""
    from kosty.providers.aws.services.sagemaker.check_no_spot_training import check_no_spot_training
    resources = {"InstanceCount": 1, "VolumeSizeInGB": 10, "InstanceType": "ml.p5.48xlarge"}
    if plan:
        resources["TrainingPlanArn"] = plan
    arn = f"arn:aws:sagemaker:us-east-1:{ACCOUNT_ID}:training-job/llm"
    aws = StubbedAWS()
    sm = aws.stub("sagemaker")
    sm.add_response("list_training_jobs", {"TrainingJobSummaries": [
        {"TrainingJobName": "llm", "TrainingJobArn": arn, "CreationTime": NOW, "TrainingJobStatus": "Completed"}]},
        {"CreationTimeAfter": ANY, "StatusEquals": "Completed", "SortBy": "CreationTime",
         "SortOrder": "Descending"})
    sm.add_response("describe_training_job", {
        "TrainingJobName": "llm", "TrainingJobArn": arn, "CreationTime": NOW,
        "TrainingJobStatus": "Completed", "SecondaryStatus": "Completed",
        "AlgorithmSpecification": {"TrainingInputMode": "File", "TrainingImage": "img"},
        "ResourceConfig": resources, "StoppingCondition": {"MaxRuntimeInSeconds": 86400},
        "ModelArtifacts": {"S3ModelArtifacts": "s3://b/k"}, "RoleArn": "arn:aws:iam::123456789012:role/r",
        "TrainingTimeInSeconds": 7200, "EnableManagedSpotTraining": False}, {"TrainingJobName": "llm"})
    with aws:
        findings = check_no_spot_training(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == (["llm"] if flagged else [])


def test_cloudwatch_003_aws_prefix_needs_its_slash():
    """Review: '/awsapp/x' is a customer namespace, '/aws/...' is AWS-vended."""
    from kosty.providers.aws.services.cloudwatch.check_unused_custom_metrics import check_unused_custom_metrics
    aws = StubbedAWS()
    cw = aws.stub("cloudwatch")
    cw.add_response("describe_alarms", {"MetricAlarms": []})
    cw.add_response("list_metrics", {"Metrics": [
        {"Namespace": "/aws/sagemaker/Endpoints", "MetricName": "CPUUtilization", "Dimensions": []},
        {"Namespace": "/awsapp/x", "MetricName": "Hits", "Dimensions": []}]})
    with aws:
        findings = check_unused_custom_metrics(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["/awsapp/x/Hits"]


def test_nlb_exactly_half_of_an_even_window_is_in_use():
    """Review: 7 days of 14 with a flow open is in use (>= half)."""
    assert _lb_003([1.0] * 7 + [0.0] * 7, days=14)[0] == []
    assert _lb_003([1.0] * 6 + [0.0] * 8, days=14)[0] != []


def test_a1_metal_counts_eight_large_units():
    from kosty.providers.aws.services._pricing import _METAL_UNITS
    assert _METAL_UNITS["a1"] == 8
