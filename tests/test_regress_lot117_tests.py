"""Lot 117 (3.13.1, mutation audit): behaviour tests for mutants that survived
the whole suite, and checks that had no dedicated test.

Offline only: botocore Stubber / MagicMock sessions, scratch HOME and AWS
files (tests/conftest.py isolates the environment for every test).
"""

import json
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS, stub_metric_data, strict_clients

NOW = datetime.now(timezone.utc)
OLD = datetime(2024, 1, 1, tzinfo=timezone.utc)
OTHER = "999999999999"


def _clean(run, check_id="t", region="us-east-1"):
    """Run *run* as the engine does and require that no error was contained."""
    with collect_contained_errors(check_id, region) as errors:
        out = run()
    assert errors.messages == []
    return out


def _stubbed(check, setup):
    """Run *check* on a StubbedAWS prepared by *setup(aws)*; no contained error."""
    aws = StubbedAWS()
    setup(aws)
    with aws:
        return _clean(lambda: check(session=aws.session, region=aws.region))


# --------------------------------------------------------------------------
# CLI helpers: a per-service command with a fake session and a stubbed engine
# --------------------------------------------------------------------------

def _finding(account=ACCOUNT_ID, resource="i-1", arn=None, service="EC2"):
    from kosty.core.models import Finding, FindingType, Severity
    return Finding(check_id="aws-ec2-001", service=service, resource_id=resource, region="us-east-1",
                   account_id=account, issue="x", severity=Severity.LOW, finding_type=FindingType.COST,
                   arn=arn)


def _service_cli(tmp_path, monkeypatch, args, config="default:\n  regions: [us-east-1]\n",
                 config_name="kosty.yaml", result=None, run_scan=None):
    """Run `kosty --config-file <config> <args>` from tmp_path/work.

    Returns (click result, run_service mock, get_aws_session mock)."""
    from kosty.cli import cli
    from kosty.core.models import ScanResult
    from kosty.providers.aws import session_utils
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    monkeypatch.chdir(work)
    path = work / config_name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(config)
    session = MagicMock()
    session.get_credentials.return_value = object()
    scan = patch("kosty.cli.utils._run_scan", side_effect=run_scan) if run_scan else \
        patch("kosty.core.engine.ScanEngine.run_service", return_value=result or ScanResult())
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=session) as get_session, \
            patch.object(session_utils, "rejected_credentials", return_value=""), \
            patch.object(session_utils, "get_account_id", return_value=ACCOUNT_ID), \
            scan as run_service:
        outcome = CliRunner().invoke(cli, ["--config-file", config_name] + args)
    return outcome, run_service, get_session


# --------------------------------------------------------------------------
# 1. --save-to outside the current directory (per-service commands)
# --------------------------------------------------------------------------

def _outside(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir(exist_ok=True)
    return outside


def test_service_command_refuses_save_to_outside_the_cwd(tmp_path, monkeypatch):
    outside = _outside(tmp_path)
    outcome, run_service, _ = _service_cli(
        tmp_path, monkeypatch, ["ec2", "audit", "--output", "json", "--save-to", str(outside)])
    assert outcome.exit_code == 1, outcome.output
    assert list(outside.iterdir()) == []
    assert not run_service.called   # refused before the scan


def test_service_command_allow_outside_cwd_flag_writes_there(tmp_path, monkeypatch):
    outside = _outside(tmp_path)
    outcome, _, _ = _service_cli(
        tmp_path, monkeypatch,
        ["ec2", "audit", "--output", "json", "--save-to", str(outside), "--allow-outside-cwd"])
    assert outcome.exit_code == 0, outcome.output
    [report] = list(outside.glob("kosty_EC2_*.json"))
    assert json.loads(report.read_text())["service"] == "EC2"


def test_service_command_save_to_allow_outside_config_writes_there(tmp_path, monkeypatch):
    outside = _outside(tmp_path)
    outcome, _, _ = _service_cli(
        tmp_path, monkeypatch, ["ec2", "audit", "--output", "json", "--save-to", str(outside)],
        config="default:\n  regions: [us-east-1]\n  save_to_allow_outside: true\n")
    assert outcome.exit_code == 0, outcome.output
    assert len(list(outside.glob("kosty_EC2_*.json"))) == 1


# --------------------------------------------------------------------------
# 2. `kosty --config-file X --profile P <service> audit` honours both
# --------------------------------------------------------------------------

def test_service_command_honours_group_config_file_and_profile(tmp_path, monkeypatch):
    config = ("default:\n  regions: [us-east-1]\n"
              "profiles:\n  eu:\n    regions: [eu-west-3]\n")
    outcome, run_service, get_session = _service_cli(
        tmp_path, monkeypatch, ["--profile", "eu", "ec2", "audit"], config=config,
        config_name="conf/team.yaml")
    assert outcome.exit_code == 0, outcome.output
    assert run_service.call_args.args[1] == ["eu-west-3"]
    assert get_session.call_args.kwargs.get("region") == "eu-west-3"


# --------------------------------------------------------------------------
# 3. --org-admin-account-id: a valid 12-digit id is accepted
# --------------------------------------------------------------------------

def _capture_org(seen):
    from kosty.core.models import ScanResult

    def run(session, reg_list, workers, config_manager, org, **kwargs):
        seen.append(dict(org))
        return ScanResult()
    return run


@pytest.mark.parametrize("position", ["command", "group"])
def test_valid_org_admin_account_id_is_accepted(tmp_path, monkeypatch, position):
    seen = []
    option = ["--org-admin-account-id", "123456789012"]
    args = (["ec2", "audit"] + option) if position == "command" else (option + ["ec2", "audit"])
    outcome, _, _ = _service_cli(tmp_path, monkeypatch, args, run_scan=_capture_org(seen))
    assert outcome.exit_code == 0, outcome.output
    assert [org["org_admin_account_id"] for org in seen] == ["123456789012"]


def test_org_admin_account_id_callback():
    from kosty.cli.utils import account_id_option
    assert account_id_option(None, None, " 123456789012 ") == "123456789012"
    assert account_id_option(None, None, None) is None


# --------------------------------------------------------------------------
# 4. iam-012: a Deny statement is not a trust
# --------------------------------------------------------------------------

def test_iam_012_cross_account_deny_is_not_reported():
    from tests.test_regress_lot20_security_high import TRUST, _iam_012
    deny = dict(TRUST, Effect="Deny", Principal={"AWS": f"arn:aws:iam::{OTHER}:root"})
    assert _clean(lambda: _iam_012(deny)) == []


def test_iam_012_cross_account_allow_is_reported():
    from tests.test_regress_lot20_security_high import TRUST, _iam_012
    allow = dict(TRUST, Principal={"AWS": f"arn:aws:iam::{OTHER}:root"})
    assert _clean(lambda: _iam_012(allow)) == [("high", "Cross-account role without ExternalId")]


# --------------------------------------------------------------------------
# 5. lb-003: an idle ALB is reported
# --------------------------------------------------------------------------

def _lb_003(requests):
    from kosty.providers.aws.services.lb.check_lb_advanced import check_underutilized_lbs
    arn = f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT_ID}:loadbalancer/app/web/abc"

    def setup(aws):
        aws.stub("elbv2").add_response("describe_load_balancers", {"LoadBalancers": [
            {"LoadBalancerArn": arn, "LoadBalancerName": "web", "Type": "application", "CreatedTime": OLD}]})
        dims = [{"Name": "LoadBalancer", "Value": "app/web/abc"}]
        # bytes and long-lived connections are read too (lot 131): none here
        stub_metric_data(aws.stub("cloudwatch"),
                         [("AWS/ApplicationELB", "RequestCount", dims),
                          ("AWS/ApplicationELB", "ProcessedBytes", dims),
                          ("AWS/ApplicationELB", "ActiveConnectionCount", dims)],
                         [requests, [], []], 86400, "Sum")
    return [(f.resource_id, f.issue, f.monthly_savings, f.arn) for f in _stubbed(check_underutilized_lbs, setup)]


def test_lb_003_idle_alb_is_reported():
    arn = f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT_ID}:loadbalancer/app/web/abc"
    assert _lb_003([3.0, 2.0]) == [("web", "Underutilized (5 requests in 7 days)", 16.43, arn)]
    assert [f[0] for f in _lb_003([99.0])] == ["web"]


@pytest.mark.parametrize("requests", [[100.0], [60.0, 600.0]])
def test_lb_003_busy_alb_is_not_reported(requests):
    assert _lb_003(requests) == []


# --------------------------------------------------------------------------
# 6. Public exposure: API Gateway stage throttling
# --------------------------------------------------------------------------

@pytest.mark.parametrize("settings,mark", [
    (None, "✗"),
    ({"*/*": {"throttlingRateLimit": 100.0}}, "✓"),
    ({"*/*": {"throttlingRateLimit": 9999.0}}, "✓"),
    ({"*/*": {"throttlingRateLimit": 10000.0}}, "✗"),
    ({"*/*": {"throttlingRateLimit": 0.0}}, "✗"),
])
def test_public_exposure_api_gateway_throttling(settings, mark):
    from tests.test_regress_lot115_security import _apigw
    stage = {"stageName": "prod", "webAclArn": "arn:aws:wafv2:us-east-1:1:regional/webacl/a/1"}
    if settings is not None:
        stage["methodSettings"] = settings
    [result], errors = _apigw(stages=[stage], resources=[])
    assert errors == []
    assert f"Throttling (prod) {mark}" in result["Protections"]


# --------------------------------------------------------------------------
# 7. Checks without a dedicated test: one positive, one negative each
# --------------------------------------------------------------------------

# --- apigateway-005 ---------------------------------------------------------

def _apigateway_005(stage):
    from kosty.providers.aws.services.apigateway.check_no_throttling import check_no_throttling

    def setup(aws):
        apigw = aws.stub("apigateway")
        apigw.add_response("get_rest_apis", {"items": [{"id": "a1", "name": "shop"}]})
        apigw.add_response("get_stages", {"item": [dict(stage, stageName="prod")]}, {"restApiId": "a1"})
    return [(f.resource_id, f.issue) for f in _stubbed(check_no_throttling, setup)]


@pytest.mark.parametrize("stage", [{}, {"methodSettings": {"*/*": {"throttlingRateLimit": 10000.0}}},
                                   {"methodSettings": {"*/*": {"throttlingBurstLimit": 50}}}])
def test_apigateway_005_stage_without_throttling_is_reported(stage):
    assert _apigateway_005(stage) == [("shop/prod", "No custom throttling configured")]


@pytest.mark.parametrize("rate", [100.0, 9999.0])
def test_apigateway_005_throttled_stage_is_not_reported(rate):
    assert _apigateway_005({"methodSettings": {"*/*": {"throttlingRateLimit": rate}}}) == []


# --- cloudwatch-002 ---------------------------------------------------------

def _cloudwatch_002(updated):
    from kosty.providers.aws.services.cloudwatch.check_unused_alarms import check_unused_alarms

    def setup(aws):
        aws.stub("cloudwatch").add_response("describe_alarms", {"MetricAlarms": [{
            "AlarmName": "cpu-high", "StateUpdatedTimestamp": updated,
            "AlarmArn": f"arn:aws:cloudwatch:us-east-1:{ACCOUNT_ID}:alarm:cpu-high"}]})
    return [(f.resource_id, f.issue, f.arn) for f in _stubbed(check_unused_alarms, setup)]


def test_cloudwatch_002_stale_alarm_is_reported():
    assert _cloudwatch_002(NOW - timedelta(days=60)) == [
        ("cpu-high", "Alarm unchanged for 30+ days", f"arn:aws:cloudwatch:us-east-1:{ACCOUNT_ID}:alarm:cpu-high")]


def test_cloudwatch_002_recent_alarm_is_not_reported():
    assert _cloudwatch_002(NOW - timedelta(days=2)) == []


# --- ebs-006 ----------------------------------------------------------------

def _ebs_006(snapshot_times):
    from kosty.providers.aws.services.ebs.check_no_recent_snapshot import check_no_recent_snapshot

    def setup(aws):
        ec2 = aws.stub("ec2")
        ec2.add_response("describe_volumes", {"Volumes": [{"VolumeId": "vol-1", "State": "in-use"}]},
                         {"Filters": [{"Name": "status", "Values": ["in-use"]}]})
        ec2.add_response("describe_snapshots", {"Snapshots": [
            {"SnapshotId": f"snap-{i}", "VolumeId": "vol-1", "State": "completed", "StartTime": t}
            for i, t in enumerate(snapshot_times)]},
            {"OwnerIds": [ACCOUNT_ID], "Filters": [{"Name": "volume-id", "Values": ["vol-1"]}]})
    return [(f.resource_id, f.issue) for f in _stubbed(check_no_recent_snapshot, setup)]


@pytest.mark.parametrize("times", [[], [NOW - timedelta(days=30), NOW - timedelta(days=8)]])
def test_ebs_006_volume_without_recent_snapshot_is_reported(times):
    assert _ebs_006(times) == [("vol-1", "No snapshot in 7+ days")]


def test_ebs_006_volume_with_recent_snapshot_is_not_reported():
    assert _ebs_006([NOW - timedelta(days=30), NOW - timedelta(days=1)]) == []


# --- iam-017 ----------------------------------------------------------------

def _iam_017(statuses):
    from kosty.providers.aws.services.iam.check_misc import check_multiple_active_keys

    def setup(aws):
        iam = aws.stub("iam")
        iam.add_response("list_users", {"Users": [{
            "UserName": "alice", "UserId": "AIDAALICEALICEALICE1", "Path": "/", "CreateDate": OLD,
            "Arn": f"arn:aws:iam::{ACCOUNT_ID}:user/alice"}], "IsTruncated": False})
        iam.add_response("list_access_keys", {"AccessKeyMetadata": [
            {"UserName": "alice", "AccessKeyId": f"AKIAKEYKEYKEYKEY{i:04d}", "Status": s, "CreateDate": OLD}
            for i, s in enumerate(statuses)]}, {"UserName": "alice"})
    return [(f.resource_id, f.issue, f.arn) for f in _stubbed(check_multiple_active_keys, setup)]


def test_iam_017_two_active_keys_are_reported():
    assert _iam_017(["Active", "Active"]) == [
        ("alice", "2 active access keys", f"arn:aws:iam::{ACCOUNT_ID}:user/alice")]


@pytest.mark.parametrize("statuses", [["Active", "Inactive"], ["Active"], ["Inactive", "Inactive"]])
def test_iam_017_one_active_key_is_not_reported(statuses):
    assert _iam_017(statuses) == []


# --- lambda-003 -------------------------------------------------------------

def _lambda_003(*functions):
    from kosty.providers.aws.services.lambda_func.check_functions import check_outdated_runtime

    def setup(aws):
        aws.stub("lambda").add_response("list_functions", {"Functions": [
            dict(fn, FunctionArn=f"arn:aws:lambda:us-east-1:{ACCOUNT_ID}:function:{fn['FunctionName']}")
            for fn in functions]})
    return [(f.resource_id, f.issue) for f in _stubbed(check_outdated_runtime, setup)]


@pytest.mark.parametrize("runtime", ["provided.al2", "provided", "python3.9", "nodejs18.x", "go1.x"])
def test_lambda_003_deprecated_runtime_is_reported(runtime):
    assert _lambda_003({"FunctionName": "fn", "Runtime": runtime}) == [("fn", f"Outdated runtime: {runtime}")]


def test_lambda_003_current_runtimes_are_not_reported():
    """provided.al2023 is not provided.al2 (no prefix matching); container
    images have no Runtime at all."""
    assert _lambda_003({"FunctionName": "os", "Runtime": "provided.al2023"},
                       {"FunctionName": "py", "Runtime": "python3.13"},
                       {"FunctionName": "image", "PackageType": "Image"}) == []


# --- lb-006 -----------------------------------------------------------------

def _lb_006(names):
    from kosty.providers.aws.services.lb.check_lb_advanced import check_classic_lbs

    def setup(aws):
        aws.stub("elb").add_response("describe_load_balancers", {"LoadBalancerDescriptions": [
            {"LoadBalancerName": name} for name in names]})
    return [(f.resource_id, f.issue, f.finding_type.value) for f in _stubbed(check_classic_lbs, setup)]


def test_lb_006_classic_load_balancer_is_reported():
    assert _lb_006(["legacy"]) == [("legacy", "Classic Load Balancer — migrate to ALB or NLB", "cost")]


def test_lb_006_no_classic_load_balancer_no_finding():
    assert _lb_006([]) == []


# --- rds-014 ----------------------------------------------------------------

def _rds_014(**extra):
    from kosty.providers.aws.services.rds import check_no_auto_minor_upgrade as mod
    from tests.test_regress_lot90_cost import _db
    with patch.object(mod, "iter_items", return_value=iter([_db("orders", **extra)])), \
            patch.object(mod, "get_account_id", return_value=ACCOUNT_ID):
        return [(f.resource_id, f.issue) for f in
                _clean(lambda: mod.check_no_auto_minor_upgrade(session=MagicMock(), region="us-east-1"))]


def test_rds_014_auto_minor_upgrade_disabled_is_reported():
    assert _rds_014(AutoMinorVersionUpgrade=False) == [("orders", "Auto minor version upgrade disabled")]


@pytest.mark.parametrize("extra", [{"AutoMinorVersionUpgrade": True}, {}])
def test_rds_014_auto_minor_upgrade_enabled_is_not_reported(extra):
    assert _rds_014(**extra) == []


# --- s3-010 -----------------------------------------------------------------

def _s3_010(versioning):
    from kosty.providers.aws.services.s3.check_data_protection import check_no_mfa_delete

    def setup(aws):
        s3 = aws.stub("s3")
        s3.add_response("list_buckets", {"Buckets": [{"Name": "logs", "BucketRegion": "eu-west-1"}]})
        s3.add_response("get_bucket_versioning", versioning, {"Bucket": "logs"})
    return [(f.resource_id, f.region, f.issue) for f in _stubbed(check_no_mfa_delete, setup)]


@pytest.mark.parametrize("versioning", [{"Status": "Enabled", "MFADelete": "Disabled"}, {"Status": "Enabled"}, {}])
def test_s3_010_bucket_without_mfa_delete_is_reported(versioning):
    assert _s3_010(versioning) == [("logs", "eu-west-1", "MFA delete not enabled")]


def test_s3_010_bucket_with_mfa_delete_is_not_reported():
    """Bug (lot 117): s3-010 read 'MfaDelete', boto3 returns 'MFADelete':
    every bucket was reported, MFA delete enabled or not."""
    assert _s3_010({"Status": "Enabled", "MFADelete": "Enabled"}) == []


# --- sagemaker-002 ----------------------------------------------------------

NOTEBOOK = {"NotebookInstanceName": "nb", "InstanceType": "ml.t3.medium",
            "NotebookInstanceArn": f"arn:aws:sagemaker:us-east-1:{ACCOUNT_ID}:notebook-instance/nb"}


def _sagemaker_002(notebooks):
    from kosty.providers.aws.services.sagemaker.check_zombie_notebooks import check_zombie_notebooks

    def setup(aws):
        # Only InService notebooks are asked for (a stopped one is not billed).
        aws.stub("sagemaker").add_response("list_notebook_instances", {"NotebookInstances": notebooks},
                                           {"StatusEquals": "InService"})
    return [(f.resource_id, f.issue, f.arn) for f in _stubbed(check_zombie_notebooks, setup)]


def test_sagemaker_002_running_notebook_is_reported():
    assert _sagemaker_002([dict(NOTEBOOK, NotebookInstanceStatus="InService")]) == [
        ("nb", "Running notebook (ml.t3.medium)", NOTEBOOK["NotebookInstanceArn"])]


def test_sagemaker_002_no_running_notebook_no_finding():
    assert _sagemaker_002([]) == []


# --- sagemaker-007 ----------------------------------------------------------

def _sagemaker_007(root_access):
    from kosty.providers.aws.services.sagemaker.check_notebook_root_access import check_notebook_root_access

    def setup(aws):
        sm = aws.stub("sagemaker")
        sm.add_response("list_notebook_instances", {"NotebookInstances": [NOTEBOOK]})
        sm.add_response("describe_notebook_instance", {"NotebookInstanceName": "nb", "RootAccess": root_access},
                        {"NotebookInstanceName": "nb"})
    return [(f.resource_id, f.issue) for f in _stubbed(check_notebook_root_access, setup)]


def test_sagemaker_007_root_access_enabled_is_reported():
    assert _sagemaker_007("Enabled") == [("nb", "Root access enabled")]


def test_sagemaker_007_root_access_disabled_is_not_reported():
    assert _sagemaker_007("Disabled") == []


# --- secretsmanager-002 -----------------------------------------------------

def _secretsmanager_002(**extra):
    from kosty.providers.aws.services.secretsmanager.check_no_rotation import check_no_rotation
    arn = f"arn:aws:secretsmanager:us-east-1:{ACCOUNT_ID}:secret:db-AbCdEf"

    def setup(aws):
        aws.stub("secretsmanager").add_response("list_secrets", {"SecretList": [dict(Name="db", ARN=arn, **extra)]})
    return [(f.resource_id, f.issue, f.arn) for f in _stubbed(check_no_rotation, setup)]


@pytest.mark.parametrize("extra", [{"RotationEnabled": False}, {}])
def test_secretsmanager_002_secret_without_rotation_is_reported(extra):
    assert _secretsmanager_002(**extra) == [
        ("db", "Secret rotation not enabled", f"arn:aws:secretsmanager:us-east-1:{ACCOUNT_ID}:secret:db-AbCdEf")]


def test_secretsmanager_002_rotated_secret_is_not_reported():
    assert _secretsmanager_002(RotationEnabled=True) == []


# --- vpc-002 ----------------------------------------------------------------

def _vpc_002(rules):
    from kosty.providers.aws.services.vpc.check_default_sg_open import check_default_sg_open

    def setup(aws):
        aws.stub("ec2").add_response("describe_security_groups", {"SecurityGroups": [{
            "GroupId": "sg-d", "GroupName": "default", "VpcId": "vpc-1", "IpPermissions": rules}]},
            {"Filters": [{"Name": "group-name", "Values": ["default"]}]})
    return [(f.resource_id, f.resource_name, f.issue) for f in _stubbed(check_default_sg_open, setup)]


def test_vpc_002_default_sg_with_inbound_rules_is_reported():
    rules = [{"IpProtocol": "-1", "UserIdGroupPairs": [{"GroupId": "sg-d"}]}]
    assert _vpc_002(rules) == [("sg-d", "default (vpc-1)", "Default security group has inbound rules")]


def test_vpc_002_default_sg_without_inbound_rules_is_not_reported():
    assert _vpc_002([]) == []


# --------------------------------------------------------------------------
# 8a. ec2-006 (RDP) and security-group rules starting at port 0
# --------------------------------------------------------------------------

def _rule(from_port, to_port, protocol="tcp", cidr="0.0.0.0/0"):
    return {"IpProtocol": protocol, "FromPort": from_port, "ToPort": to_port, "IpRanges": [{"CidrIp": cidr}]}


def _ec2_open_ports(check, rules):
    from kosty.providers.aws.services.ec2 import check_open_ports as mod
    sg = {"GroupId": "sg-1", "IpPermissions": rules}
    inst = {"InstanceId": "i-1", "State": {"Name": "running"}, "PublicIpAddress": "203.0.113.5",
            "SecurityGroups": [{"GroupId": "sg-1"}]}
    with patch.object(mod, "iter_items", side_effect=lambda *a, **k: iter([sg])), \
            patch.object(mod, "iter_instances", side_effect=lambda *a, **k: iter([inst])), \
            patch.object(mod, "get_account_id", return_value=ACCOUNT_ID):
        return [(f.resource_id, f.issue) for f in
                _clean(lambda: getattr(mod, check)(session=MagicMock(), region="us-east-1"))]


@pytest.mark.parametrize("rule", [_rule(3389, 3389), _rule(3000, 4000), _rule(0, 65535), {"IpProtocol": "-1",
                                  "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
def test_ec2_006_rdp_open_to_the_internet_is_reported(rule):
    assert _ec2_open_ports("check_rdp_open", [rule]) == [("i-1", "RDP port 3389 open to 0.0.0.0/0")]


@pytest.mark.parametrize("rule", [_rule(22, 22), _rule(0, 1024), _rule(3389, 3389, cidr="10.0.0.0/8"),
                                  _rule(3389, 3389, protocol="udp")])
def test_ec2_006_rdp_closed_is_not_reported(rule):
    assert _ec2_open_ports("check_rdp_open", [rule]) == []


def _sg_check(check, rules):
    from kosty.providers.aws.services.sg import check_security_groups, check_sg_advanced
    mod = check_security_groups if hasattr(check_security_groups, check) else check_sg_advanced
    sg = {"GroupId": "sg-1", "GroupName": "web", "IpPermissions": rules}
    with patch.object(mod, "iter_items", side_effect=lambda *a, **k: iter([sg])), \
            patch.object(mod, "get_account_id", return_value=ACCOUNT_ID):
        return [f.issue for f in _clean(lambda: getattr(mod, check)(session=MagicMock(), region="us-east-1"))]


@pytest.mark.parametrize("from_port", [0, 1])
def test_sg_002_rule_from_port_0_or_1_to_65535_is_all_ports(from_port):
    assert _sg_check("check_all_ports_open", [_rule(from_port, 65535)]) == ["All tcp ports open to 0.0.0.0/0"]


@pytest.mark.parametrize("rule", [_rule(0, 1024), _rule(2, 65535), _rule(0, 0)])
def test_sg_002_rule_from_port_0_not_to_65535_is_not_all_ports(rule):
    assert _sg_check("check_all_ports_open", [rule]) == []


def test_sg_004_range_starting_at_port_0_is_shown_as_is():
    assert _sg_check("check_database_ports_open", [_rule(0, 5432)]) == [
        "Database ports open to 0.0.0.0/0 (ports 0-5432)"]


def test_sg_utils_port_0_boundaries():
    from kosty.providers.aws.sg_utils import format_ranges, rule_is_all_ports, rule_port_range
    assert rule_port_range(_rule(0, 1024)) == (0, 1024)
    assert rule_port_range(_rule(0, 0)) == (0, 0)
    assert rule_port_range(_rule(-1, -1)) == (0, 65535)
    assert rule_is_all_ports(_rule(0, 65535)) and rule_is_all_ports(_rule(1, 65535))
    assert not rule_is_all_ports(_rule(0, 65534)) and not rule_is_all_ports(_rule(2, 65535))
    assert format_ranges([(0, 65535)]) == "all" and format_ranges([(1, 65535)]) == "all"
    assert format_ranges([(0, 1024), (2, 65535)]) == "0-1024, 2-65535"


# --------------------------------------------------------------------------
# 8b. `kosty ai`: exclude.arns only drops the matching findings
# --------------------------------------------------------------------------

def test_ai_audit_keeps_findings_whose_arn_is_not_excluded(tmp_path, monkeypatch):
    from kosty.core.models import ScanResult
    role = f"arn:aws:iam::{ACCOUNT_ID}:role/"
    findings = [_finding(resource="excluded", arn=role + "excluded-1", service="Bedrock"),
                _finding(resource="kept", arn=role + "kept", service="Bedrock"),
                _finding(resource="no-arn", service="Bedrock")]

    def run(session, reg_list, workers, config_manager, org, service=None, **kwargs):
        return ScanResult(findings=list(findings) if service == "Bedrock" else [])
    config = ("default:\n  regions: [us-east-1]\n"
              f"exclude:\n  arns:\n    - \"{role}excluded-*\"\n")
    with patch("kosty.cli.ai_commands._run_scan", side_effect=run):
        outcome, _, _ = _service_cli(tmp_path, monkeypatch, ["ai", "audit", "--output", "json"], config=config)
    assert outcome.exit_code == 0, outcome.output
    [report] = list((tmp_path / "work").glob("kosty_ai_*.json"))
    data = json.loads(report.read_text())
    assert sorted(item["ResourceId"] for item in data["results"][ACCOUNT_ID]) == ["kept", "no-arn"]
    assert data["total_issues"] == 2


# --------------------------------------------------------------------------
# 8c. WAF: CloudFront distributions' web ACLs
# --------------------------------------------------------------------------

ACL_ARN = f"arn:aws:wafv2:us-east-1:{ACCOUNT_ID}:global/webacl/edge/1111"


def _cloudfront_session(*pages):
    cloudfront = MagicMock()
    cloudfront.get_paginator.return_value.paginate.return_value = [
        {"DistributionList": {"Items": items}} for items in pages]
    # no distribution tenant uses the ACL (lot 188: waf-001 reads them too)
    cloudfront.list_distribution_tenants_by_customization.return_value = {"DistributionTenantList": []}
    session = MagicMock()
    session.client.side_effect = strict_clients({"cloudfront": cloudfront})
    return session, cloudfront


def test_waf_cloudfront_web_acl_ids_reads_every_distribution():
    from kosty.providers.aws.services.waf._acls import cloudfront_web_acl_ids
    session, cloudfront = _cloudfront_session([{"Id": "E1", "WebACLId": ACL_ARN}, {"Id": "E2", "WebACLId": ""}],
                                              [{"Id": "E3", "WebACLId": "legacy-classic-id"}, {"Id": "E4"}])
    assert _clean(lambda: cloudfront_web_acl_ids(session)) == {ACL_ARN, "legacy-classic-id"}
    cloudfront.get_paginator.assert_called_with("list_distributions")


@pytest.mark.parametrize("distributions,reported", [([{"Id": "E1", "WebACLId": ACL_ARN}], []),
                                                    ([{"Id": "E1", "WebACLId": ""}], ["edge"])])
def test_waf_001_cloudfront_acl_attached_to_a_distribution(distributions, reported):
    from kosty.providers.aws.services.waf import check_unassociated_acls as mod
    session, _ = _cloudfront_session(distributions)
    waf = MagicMock()
    waf.list_resources_for_web_acl.return_value = {"ResourceArns": []}   # no Amplify app
    acl = {"Name": "edge", "Id": "1111", "ARN": ACL_ARN}
    with patch.object(mod, "iter_web_acls", return_value=iter([(waf, "CLOUDFRONT", acl, "us-east-1")])), \
            patch.object(mod, "get_account_id", return_value=ACCOUNT_ID):
        findings = _clean(lambda: mod.check_unassociated_acls(session=session, region="us-east-1"))
    assert [f.resource_id for f in findings] == reported


# --------------------------------------------------------------------------
# 8d. bedrock-004 (shadow AI): approval tags are honoured
# --------------------------------------------------------------------------

AI_GRANT = {"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": "*"}


def _bedrock_004_snapshot(tags):
    from kosty.providers.aws.services.bedrock.check_shadow_ai import check_shadow_ai
    from tests.test_regress_lot20_security_high import _role
    from tests.test_regress_lot25_iam import _snapshot
    role = dict(_role("chatbot", AI_GRANT), Tags=tags)
    aws = _snapshot(roles=[role])
    with aws:
        return [f.resource_id for f in _clean(lambda: check_shadow_ai(session=aws.session, region=aws.region))]


def _bedrock_004_fallback(tags):
    """GetAccountAuthorizationDetails denied: the per-role path (ListRoleTags)."""
    from kosty.providers.aws.services.bedrock.check_shadow_ai import check_shadow_ai

    def setup(aws):
        iam = aws.stub("iam")
        iam.add_client_error("get_account_authorization_details", "AccessDenied")
        iam.add_response("list_roles", {"Roles": [{
            "Path": "/", "RoleName": "chatbot", "RoleId": "AROACHATBOTCHATBOT01", "CreateDate": OLD,
            "Arn": f"arn:aws:iam::{ACCOUNT_ID}:role/chatbot"}]})
        iam.add_response("list_role_policies", {"PolicyNames": ["inline"]}, {"RoleName": "chatbot"})
        iam.add_response("get_role_policy", {"RoleName": "chatbot", "PolicyName": "inline",
                                             "PolicyDocument": json.dumps({"Statement": [AI_GRANT]})},
                         {"RoleName": "chatbot", "PolicyName": "inline"})
        iam.add_response("list_attached_role_policies", {"AttachedPolicies": []}, {"RoleName": "chatbot"})
        iam.add_response("list_role_tags", {"Tags": tags}, {"RoleName": "chatbot"})
    from kosty.providers.aws.services.iam import _authz
    _authz.clear_cache()
    return [f.resource_id for f in _stubbed(check_shadow_ai, setup)]


@pytest.mark.parametrize("path", [_bedrock_004_snapshot, _bedrock_004_fallback])
@pytest.mark.parametrize("key", ["ai-project", "AI_Project", "ml-project", "ml_project", "GenAI"])
def test_bedrock_004_approved_role_is_not_reported(path, key):
    assert path([{"Key": key, "Value": "chatbot"}]) == []


@pytest.mark.parametrize("path", [_bedrock_004_snapshot, _bedrock_004_fallback])
@pytest.mark.parametrize("tags", [[], [{"Key": "project", "Value": "ai-project"}]])
def test_bedrock_004_unapproved_role_is_reported(path, tags):
    assert path(tags) == ["chatbot"]


# --------------------------------------------------------------------------
# 8e. lb-002: an HTTP -> HTTP redirect does not enforce HTTPS
# --------------------------------------------------------------------------

def _lb_002(actions):
    from kosty.providers.aws.services.lb.check_load_balancers import check_http_without_redirect
    arn = f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT_ID}:loadbalancer/app/web/abc"

    def setup(aws):
        elb = aws.stub("elbv2")
        elb.add_response("describe_load_balancers", {"LoadBalancers": [
            {"LoadBalancerArn": arn, "LoadBalancerName": "web", "Type": "application"}]})
        elb.add_response("describe_listeners", {"Listeners": [{"Protocol": "HTTP", "Port": 80,
                                                               "DefaultActions": actions}]},
                         {"LoadBalancerArn": arn})
        aws.stub("elb").add_response("describe_load_balancers", {"LoadBalancerDescriptions": []})   # lot 121: CLBs too
    return [(f.resource_id, f.issue) for f in _stubbed(check_http_without_redirect, setup)]


def _redirect(protocol):
    return {"Type": "redirect", "RedirectConfig": {"Protocol": protocol, "Port": "443", "StatusCode": "HTTP_301"}}


@pytest.mark.parametrize("actions", [[_redirect("HTTP")], [_redirect("#{protocol}")],
                                     [{"Type": "forward", "TargetGroupArn": "arn:aws:elasticloadbalancing:"
                                       f"us-east-1:{ACCOUNT_ID}:targetgroup/tg/1"}]])
def test_lb_002_http_listener_without_https_redirect_is_reported(actions):
    assert _lb_002(actions) == [("web", "HTTP listener without HTTPS redirect")]


def test_lb_002_http_to_https_redirect_is_not_reported():
    assert _lb_002([_redirect("HTTPS")]) == []


# --------------------------------------------------------------------------
# 8f. S3 "meaning of public": aws:SourceIp boundaries (/8 IPv4, /32 IPv6)
# --------------------------------------------------------------------------

@pytest.mark.parametrize("cidr,restricts", [
    ("11.0.0.0/8", True), ("12.0.0.0/7", False), ("203.0.113.0/24", True),
    ("2001:db8::/32", True), ("2001:db8::/31", False), ("2001:db8::/48", True),
    ("10.0.0.0/8", True), ("172.16.0.0/12", True),
])
def test_source_ip_breadth_boundaries(cidr, restricts):
    from kosty.providers.aws.policy_utils import public_statements, restricts_caller
    condition = {"IpAddress": {"aws:SourceIp": cidr}}
    assert restricts_caller(condition) is restricts
    statement = {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
                 "Resource": "arn:aws:s3:::logs/*", "Condition": condition}
    assert bool(public_statements({"Statement": [statement]})) is (not restricts)


# --------------------------------------------------------------------------
# 8g. Assumed sessions keep the aws_profile configuration
# --------------------------------------------------------------------------

def test_assumed_session_keeps_the_aws_profile_config(tmp_path, monkeypatch):
    import boto3
    from kosty.providers.aws import assume
    (tmp_path / "config").write_text("[profile base]\nregion = us-east-1\naws_access_key_id = AKIAFAKE\n"
                                     "aws_secret_access_key = x\nmax_attempts = 7\nretry_mode = standard\n")
    (tmp_path / "credentials").write_text("")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "credentials"))
    base = boto3.Session(profile_name="base")
    creds = {"Credentials": {"AccessKeyId": "ASIAFAKE", "SecretAccessKey": "s", "SessionToken": "t",
                             "Expiration": NOW + timedelta(hours=1)}}
    sts = MagicMock()
    sts.assume_role.return_value = creds
    with patch.object(type(base), "client", lambda self, *a, **k: sts):
        session = assume.assumed_session(base, "arn:aws:iam::123456789012:role/A", "kosty", "eu-west-1")
    client = session.client("s3")
    assert client.meta.config.retries.get("total_max_attempts") == 7   # the profile's max_attempts
    assert client.meta.region_name == "eu-west-1"                      # the scan's region wins
    assert session.get_credentials().get_frozen_credentials().access_key == "ASIAFAKE"


# --------------------------------------------------------------------------
# 8h. A per-service report of one account is named after it, not `org`
# --------------------------------------------------------------------------

def test_report_account_names():
    from kosty.cli.utils import _report_account
    one = [{"AccountId": "111111111111"}, {"AccountId": "111111111111"}, {}]
    assert _report_account(one) == "111111111111"
    assert _report_account(one, organization=True) == "org"
    assert _report_account(one + [{"AccountId": "222222222222"}]) == "org"
    assert _report_account([]) == "unknown"
    with patch("kosty.providers.aws.session_utils.get_account_id", return_value=ACCOUNT_ID):
        assert _report_account([], session=MagicMock()) == ACCOUNT_ID


def test_service_report_of_one_account_is_named_after_it(tmp_path, monkeypatch):
    from kosty.core.models import ScanResult
    result = ScanResult(findings=[_finding(account="111111111111", resource="i-1"),
                                  _finding(account="111111111111", resource="i-2")])
    outcome, _, _ = _service_cli(tmp_path, monkeypatch, ["ec2", "audit", "--output", "json"], result=result)
    assert outcome.exit_code == 0, outcome.output
    assert [p.name.split("_")[2] for p in (tmp_path / "work").glob("kosty_EC2_*.json")] == ["111111111111"]


# --------------------------------------------------------------------------
# 8i. rds-002: smallest class per family (cached), too-new instances skipped
# --------------------------------------------------------------------------

def _rds_002(dbs, orderable):
    from kosty.providers.aws.services.rds import check_oversized_instances as mod
    rds = MagicMock()
    paginate = rds.get_paginator.return_value.paginate
    paginate.side_effect = lambda **kw: iter([{"OrderableDBInstanceOptions": [
        {"DBInstanceClass": klass} for klass in orderable]}])
    session = MagicMock()
    session.client.side_effect = lambda service, *a, **k: rds if service == "rds" else MagicMock()
    queried = []

    def metrics(cw, queries, *args, **kwargs):
        keys = [q[0] for q in queries]
        queried.extend(keys)
        return {key: [2.0, 3.0] for key in keys}
    with patch.object(mod, "iter_items", return_value=iter(dbs)), \
            patch.object(mod, "get_account_id", return_value=ACCOUNT_ID), \
            patch.object(mod, "metric_values", side_effect=metrics):
        findings = _clean(lambda: mod.check_oversized_instances(session=session, region="us-east-1"))
    return [f.resource_id for f in findings], queried, [c.kwargs for c in paginate.call_args_list]


def _rds(identifier, klass, created=OLD, version="8.0.35"):
    return {"DBInstanceIdentifier": identifier, "DBInstanceClass": klass, "Engine": "mysql",
            "EngineVersion": version, "DBInstanceStatus": "available", "InstanceCreateTime": created,
            "DBInstanceArn": f"arn:aws:rds:us-east-1:{ACCOUNT_ID}:db:{identifier}"}


ORDERABLE = ["db.r6g.2xlarge", "db.r6g.large", "db.r6g.xlarge", "db.t3.micro", "db.t4g.medium", "db.t4g.small"]


def test_rds_002_smallest_of_each_family_is_skipped_and_the_answer_cached():
    findings, queried, calls = _rds_002(
        [_rds("r-large", "db.r6g.large"), _rds("r-xlarge", "db.r6g.xlarge"),
         _rds("t4g-small", "db.t4g.small"), _rds("t4g-medium", "db.t4g.medium")], ORDERABLE)
    assert queried == ["r-xlarge", "t4g-medium"]
    assert findings == ["r-xlarge", "t4g-medium"]
    assert calls == [{"Engine": "mysql", "EngineVersion": "8.0.35"}]   # once per engine version


def test_rds_002_orderable_options_per_engine_version():
    _findings, _queried, calls = _rds_002(
        [_rds("a", "db.r6g.xlarge"), _rds("b", "db.r6g.xlarge", version="8.4.3")], ORDERABLE)
    assert calls == [{"Engine": "mysql", "EngineVersion": "8.0.35"}, {"Engine": "mysql", "EngineVersion": "8.4.3"}]


def test_rds_002_too_new_instance_is_skipped():
    findings, queried, _calls = _rds_002(
        [_rds("new", "db.r6g.2xlarge", created=NOW - timedelta(days=2)),
         _rds("old", "db.r6g.2xlarge", created=NOW - timedelta(days=30))], ORDERABLE)
    assert queried == ["old"] and findings == ["old"]


# --- review of lot 117: window boundaries ----------------------------------

@pytest.mark.parametrize("days_ago,reported", [(31, True), (29, False)])
def test_cloudwatch_002_thirty_day_boundary(days_ago, reported):
    assert bool(_cloudwatch_002(NOW - timedelta(days=days_ago))) is reported


def test_lb_003_measures_seven_days():
    from unittest.mock import patch as _patch
    from kosty.providers.aws.services.lb import check_lb_advanced as mod
    seen = []

    def metrics(cw, queries, start, end, *args, **kwargs):
        seen.append(end - start)
        return {}
    lb = {"LoadBalancerArn": f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT_ID}:loadbalancer/app/web/abc",
          "LoadBalancerName": "web", "Type": "application", "CreatedTime": OLD}
    with _patch.object(mod, "iter_items", return_value=iter([lb])), \
            _patch.object(mod, "get_account_id", return_value=ACCOUNT_ID), \
            _patch.object(mod, "metric_values", side_effect=metrics):
        mod.check_underutilized_lbs(session=MagicMock(), region="us-east-1")
    assert seen and all(abs(delta - timedelta(days=7)) < timedelta(seconds=5) for delta in seen)
