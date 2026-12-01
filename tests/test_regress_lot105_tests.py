"""Regression tests for lot 105 (3.13.1, 27th audit): behaviour tests for
mutants that survived (source-grep tests), report fields, signals, dashboard."""

import json
import signal
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

from kosty.providers.aws.error_utils import collect_contained_errors


# --------------------------------------------------------------------------
# 1. ARNs of sqs-001 and the API Gateway checks (the test only looked for "arn=")
# --------------------------------------------------------------------------

def _run(module_path, function, items, region="us-gov-west-1", stages=None):
    import importlib
    mod = importlib.import_module(module_path)
    client = MagicMock()
    client.get_queue_attributes.return_value = {"Attributes": {}}
    client.get_stages.return_value = {"item": stages or []}
    session = MagicMock()
    session.client.return_value = client
    with patch.object(mod, "iter_items", side_effect=lambda *a, **k: iter(items.get(a[1], []))), \
            patch.object(mod, "get_account_id", return_value="123456789012"):
        with collect_contained_errors("x", region) as errors:
            findings = getattr(mod, function)(session=session, region=region)
    assert errors.messages == []
    return [f.arn for f in findings]


S = "kosty.providers.aws.services."


def test_sqs_arn():
    assert _run(S + "sqs.check_no_encryption", "check_no_encryption",
                {"list_queues": ["https://sqs.us-gov-west-1.amazonaws.com/123456789012/orders"]}) == [
        "arn:aws-us-gov:sqs:us-gov-west-1:123456789012:orders"]


def test_apigateway_domain_arn():
    assert _run(S + "apigateway.check_custom_domain_no_tls12", "check_custom_domain_no_tls12",
                {"get_domain_names": [{"domainName": "api.example.com", "securityPolicy": "TLS_1_0"}]}) == [
        "arn:aws-us-gov:apigateway:us-gov-west-1::/domainnames/api.example.com"]


def test_apigateway_method_arn():
    items = {"get_rest_apis": [{"id": "a1", "name": "shop"}],
             "get_resources": [{"path": "/", "resourceMethods": {"GET": {"authorizationType": "NONE"}}}]}
    assert _run(S + "apigateway.check_no_authorization", "check_no_authorization", items) == [
        "arn:aws-us-gov:apigateway:us-gov-west-1::/restapis/a1"]


@pytest.mark.parametrize("module,function", [("check_no_logging", "check_no_logging"),
                                             ("check_no_waf", "check_no_waf")])
def test_apigateway_stage_arns(module, function):
    assert _run(S + "apigateway." + module, function, {"get_rest_apis": [{"id": "a1", "name": "shop"}]},
                stages=[{"stageName": "prod"}]) == [
        "arn:aws-us-gov:apigateway:us-gov-west-1::/restapis/a1/stages/prod"]


# --------------------------------------------------------------------------
# 2. "managed by" notes in the EC2 findings themselves
# --------------------------------------------------------------------------

ASG = [{"Key": "aws:autoscaling:groupName", "Value": "web-asg"}]


@pytest.mark.parametrize("check,instance_type,tags,label", [
    ("idle", "m5.large", ASG, "Auto Scaling group web-asg"),
    ("idle", "g5.xlarge", ASG, "Auto Scaling group web-asg"),
    ("oversized", "m5.16xlarge", ASG + [{"Key": "eks:nodegroup-name", "Value": "ng"}], "EKS node group ng"),
])
def test_ec2_findings_name_their_manager(check, instance_type, tags, label):
    from tests.test_regress_lot39_cost import _ec2
    [(_sev, _saving, risk)] = _ec2(check, instance_type, Tags=tags)
    assert f"managed by {label}:" in risk


# --------------------------------------------------------------------------
# 3. rds-001: an Oracle mounted replica in the same region is skipped before
#    any metric is read
# --------------------------------------------------------------------------

def test_rds_001_skips_oracle_mounted_replica():
    from kosty.providers.aws.services.rds.check_idle_instances import check_idle_instances
    from tests.aws_stubs import ACCOUNT_ID, StubbedAWS
    from tests.test_regress_lot44_cost import OLD, _clean
    db = {"DBInstanceIdentifier": "orders-dr", "DBInstanceClass": "db.r5.4xlarge", "Engine": "oracle-ee",
          "DBInstanceStatus": "available", "InstanceCreateTime": OLD, "MultiAZ": False, "ReplicaMode": "mounted",
          "ReadReplicaSourceDBInstanceIdentifier": "orders",
          "DBInstanceArn": f"arn:aws:rds:us-east-1:{ACCOUNT_ID}:db:orders-dr"}
    aws = StubbedAWS()
    aws.stub("rds").add_response("describe_db_instances", {"DBInstances": [db]}, {})
    aws.stub("cloudwatch")   # no response: a metric read would fail the check
    with aws:
        assert _clean(lambda: check_idle_instances(session=aws.session, region=aws.region)) == []


# --------------------------------------------------------------------------
# 4. lb-001: unhealthy.draining is served (fail-open); a listener error is recorded
# --------------------------------------------------------------------------

def test_lb001_unhealthy_draining_is_fail_open():
    from tests.test_regress_lot99_cost import _lb001
    [finding] = _lb001([{"Target": {"Id": "i-1"}, "TargetHealth": {"State": "unhealthy.draining"}}])
    assert finding.severity.value == "low" and not finding.monthly_savings


def test_lb001_listener_error_is_recorded():
    from kosty.providers.aws.services.lb import check_load_balancers as mod
    elb = MagicMock()
    elb.describe_target_groups.return_value = {"TargetGroups": [{"TargetGroupArn": "tg"}]}
    elb.describe_target_health.return_value = {"TargetHealthDescriptions": []}
    elb.describe_listeners.side_effect = ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}},
                                                     "DescribeListeners")
    session = MagicMock()
    session.client.return_value = elb
    lb = {"LoadBalancerName": "web", "LoadBalancerArn": "arn:aws:elasticloadbalancing:us-east-1:1:loadbalancer/app/web/1",
          "Type": "application", "CreatedTime": datetime(2025, 1, 1, tzinfo=timezone.utc)}
    with patch.object(mod, "iter_items", return_value=iter([lb])), patch.object(mod, "get_account_id", return_value="1"):
        with collect_contained_errors("aws-lb-001", "us-east-1") as errors:
            findings = mod.check_no_healthy_targets(session=session, region="us-east-1")
    assert findings and errors.messages


# --------------------------------------------------------------------------
# 5. IAM: a leading `?` can match every type too
# --------------------------------------------------------------------------

def test_leading_question_mark_on_the_own_user():
    from tests.test_regress_lot93_security import _iam_018_user, _user
    statement = {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": "arn:aws:iam::*:?ser/alice"}
    assert "PutUserPolicy" in _iam_018_user(_user("alice", statement))


# --------------------------------------------------------------------------
# 6. Per-service JSON: total_accounts always present (0 when the account is unknown)
# --------------------------------------------------------------------------

def test_per_service_report_always_has_total_accounts(tmp_path, monkeypatch):
    from kosty.cli import utils
    monkeypatch.chdir(tmp_path)
    utils._output_findings([], "LB", "json", save_to=str(tmp_path), session=None)
    [report] = tmp_path.glob("kosty_LB_*.json")
    assert json.loads(report.read_text(encoding="utf-8"))["summary"]["total_accounts"] == 0


# --------------------------------------------------------------------------
# 7. Signals: teardown ignores SIGINT and our SIGTERM; start() inside the try
# --------------------------------------------------------------------------

def test_teardown_ignores_further_interrupts():
    import kosty.cli as cli_module
    with patch.object(cli_module.cli, "main", side_effect=SystemExit(0)):
        with pytest.raises(SystemExit):
            cli_module.main()
    assert signal.getsignal(signal.SIGINT) is signal.SIG_IGN
    assert signal.getsignal(signal.SIGTERM) in (signal.SIG_IGN, signal.SIG_DFL)   # never our handler


def test_interrupt_while_the_engine_thread_starts_cancels():
    import threading
    from kosty.cli.utils import _off_main_thread
    engine = MagicMock()
    with patch.object(threading.Thread, "start", side_effect=KeyboardInterrupt):
        with pytest.raises(KeyboardInterrupt):
            _off_main_thread(engine, lambda: None)
    engine.cancel.assert_called_once()


# --------------------------------------------------------------------------
# 8. Dashboard: a --profiles summary is recognised (no findings cards)
# --------------------------------------------------------------------------

def test_dashboard_recognises_a_profiles_summary():
    from tests.test_regress_lot24_docs_tests import _node
    summary = {"total_profiles": 2, "total_issues": 5, "total_savings": 10, "profiles": {}}
    report = {"results": {"1": []}, "summary": {"total_accounts": 1}}
    assert _node(f"console.log(JSON.stringify([isProfilesSummary({json.dumps(summary)}),"
                 f" isProfilesSummary({json.dumps(report)}), isProfilesSummary(null)]))") == [True, False, False]
