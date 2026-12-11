"""Regression tests for lot 68 (3.13.1, 16th audit): test gaps found by mutation, dashboard numbers."""

import json
import os
import shutil
import subprocess
import sys
from unittest.mock import patch

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS
from tests.test_regress_lot20_security_high import _managed
from tests.test_regress_lot25_iam import _iam_018, _snapshot, _user

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# --------------------------------------------------------------------------
# 1. rds-001 / rds-002 pass the instance's LicenseModel to the note
# --------------------------------------------------------------------------

@pytest.mark.parametrize("check", ["rds-001", "rds-002"])
def test_rds_checks_pass_the_licence_model(check):
    from tests.test_regress_lot39_cost import _rds_001
    from tests.test_regress_lot44_cost import _rds_002
    from kosty.providers.aws.services.rds import check_idle_instances, check_oversized_instances
    module = sys.modules[(check_idle_instances if check == "rds-001" else check_oversized_instances).__name__]
    calls = []
    with patch.object(module, "engine_price_note", lambda *args: calls.append(args) or ""):
        if check == "rds-001":
            _rds_001([0.0])
        else:
            _rds_002("db.r5.4xlarge", "mysql", ["db.r5.large", "db.r5.4xlarge"])
    # engine, LicenseModel and (lot 181) the instance class and its processor features
    assert calls and all(len(args) == 4 and args[2] == "db.r5.4xlarge" for args in calls)


# --------------------------------------------------------------------------
# 2. The IAM fallback callers pass the principal's ARN
# --------------------------------------------------------------------------

def _fallback_iam(aws, users=(), roles=()):
    from datetime import datetime, timezone
    from kosty.providers.aws.services.iam import _authz
    _authz.clear_cache()
    iam = aws.stub("iam")
    iam.add_client_error("get_account_authorization_details", "AccessDenied",
                         expected_params={"Filter": ["User", "Role", "Group", "LocalManagedPolicy"]})
    now = datetime.now(timezone.utc)
    iam.add_response("list_users", {"Users": [
        {"UserName": u, "UserId": "AIDAXXXXXXXXXXXXXXXXX", "Path": "/dev/", "CreateDate": now,
         "Arn": f"arn:aws-us-gov:iam::{ACCOUNT_ID}:user/dev/{u}"} for u in users]})
    return iam, now


def test_iam_018_fallback_passes_the_principal_arn():
    from kosty.providers.aws.services.iam import check_privilege_escalation as check
    from kosty.providers.aws.services.iam._permissions import _Permissions
    module = sys.modules[check.check_privilege_escalation.__module__]
    aws = StubbedAWS()
    iam, _now = _fallback_iam(aws, users=["alice"])
    iam.add_response("list_roles", {"Roles": []})
    arns = []
    with aws, patch.object(module, "_get_actions", lambda iam, ptype, name, arn=None: arns.append(arn) or _Permissions()):
        with collect_contained_errors("t", "us-east-1"):
            module.check_privilege_escalation(session=aws.session, region=aws.region)
    assert arns == [f"arn:aws-us-gov:iam::{ACCOUNT_ID}:user/dev/alice"]


def test_iam_008_fallback_passes_the_principal_arn():
    from kosty.providers.aws.services.iam import check_admin_no_mfa as check
    from kosty.providers.aws.services.iam._permissions import _Permissions
    module = sys.modules[check.check_admin_no_mfa.__module__]
    aws = StubbedAWS()
    _fallback_iam(aws, users=["alice"])
    arns = []
    with aws, patch.object(module, "_get_actions", lambda iam, ptype, name, arn=None: arns.append(arn) or _Permissions()):
        module.check_admin_no_mfa(session=aws.session, region=aws.region)
    assert arns == [f"arn:aws-us-gov:iam::{ACCOUNT_ID}:user/dev/alice"]


# --------------------------------------------------------------------------
# 3. Snapshot path: partition and boundary user path
# --------------------------------------------------------------------------

def test_govcloud_user_deny_on_own_user_counts_on_the_snapshot_path():
    gov_self = "arn:aws-us-gov:iam::*:user/${aws:username}"
    user = _user("alice", {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": gov_self},
                 {"Effect": "Deny", "Action": "iam:PutUserPolicy", "Resource": gov_self})
    user["Arn"] = f"arn:aws-us-gov:iam::{ACCOUNT_ID}:user/alice"
    assert _iam_018(users=[user]) == []


def test_boundary_uses_the_user_path():
    from kosty.providers.aws.services.iam.check_privilege_escalation import check_privilege_escalation
    dev_self = "arn:aws:iam::*:user/dev/${aws:username}"
    # (lot 168: the boundary admits a path the user lacks, else the write onto itself is capped)
    boundary = _managed("b", {"Effect": "Allow", "Action": ["s3:*", "iam:PassRole", "lambda:*"], "Resource": "*"},
                        {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": dev_self})
    user = _user("alice", {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": dev_self})
    user["Path"] = "/dev/"
    user["Arn"] = f"arn:aws:iam::{ACCOUNT_ID}:user/dev/alice"
    user["PermissionsBoundary"] = {"PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": boundary["Arn"]}
    aws = _snapshot(users=[user], policies=[boundary])
    with aws:
        with collect_contained_errors("t", "us-east-1"):
            issues = [f.issue for f in check_privilege_escalation(session=aws.session, region=aws.region)]
    assert "User can escalate via PutUserPolicy" in issues


# --------------------------------------------------------------------------
# 4. nat-001: a ListMetrics failure on a later page leaves no partial series
# --------------------------------------------------------------------------

def test_list_metrics_failure_on_a_later_page_makes_the_gateway_unknown():
    from kosty.providers.aws.services.nat.check_unused_nat_gateways import check_unused_nat_gateways
    from tests.test_regress_lot53_nat_security import _dims, _regional
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_nat_gateways", {"NatGateways": [_regional()]})
    cw = aws.stub("cloudwatch")
    params = {"Namespace": "AWS/NATGateway", "MetricName": "BytesOutToDestination",
              "Dimensions": [{"Name": "NatGatewayId", "Value": "nat-r"}]}
    cw.add_response("list_metrics", {"Metrics": [{"Namespace": "AWS/NATGateway", "MetricName": "BytesOutToDestination",
                                                  "Dimensions": _dims("us-east-1a")}], "NextToken": "p2"}, params)
    cw.add_client_error("list_metrics", "Throttling", "Rate exceeded", http_status_code=400,
                        expected_params=dict(params, NextToken="p2"))
    with aws:
        with collect_contained_errors("t", "us-east-1") as errors:
            assert check_unused_nat_gateways(session=aws.session, region=aws.region) == []
    assert all("Throttling" in m for m in errors.messages)


# --------------------------------------------------------------------------
# 5. Dashboard: string savings are added as numbers
# --------------------------------------------------------------------------

@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_dashboard_adds_string_savings_as_numbers():
    with open(os.path.join(ROOT, "dashboard", "index.html"), encoding="utf-8") as fh:
        text = fh.read()
    code = text[text.index("// kosty:data-begin"):text.index("// kosty:data-end")]
    report = {"scan_timestamp": "x", "results": {"1": [
        {"AccountId": "1", "Region": "r", "Service": "EC2", "ResourceId": "i-1", "type": "cost", "severity": "low",
         "monthly_savings": "15", "priced_volumes": {"vol-1": "10", "vol-2": "5"}}]}}
    out = subprocess.run(["node", "-e", code + f"console.log(JSON.stringify(getStats({json.dumps(report)}, 'cost')"
                                                ".totalMonthlySavings));"], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    assert json.loads(out.stdout) == 15
