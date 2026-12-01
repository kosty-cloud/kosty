"""Regression tests for lot 107 (3.13.1, 28th audit): split administrator,
rds-015 coverage, cloudtrail-001 risk text."""

from unittest.mock import MagicMock, patch

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.test_regress_lot20_security_high import _role
from tests.test_regress_lot43_security import _iam_018
from tests.test_regress_lot101_core import _ct

ADMIN = "Role has full administrator access (every escalation path)"
POWER_USER = {"Effect": "Allow", "NotAction": ["iam:*", "organizations:*", "account:*"], "Resource": "*"}


@pytest.mark.parametrize("statements", [
    # PowerUserAccess + IAMFullAccess: organizations:* / account:* leave the IAM writes
    [POWER_USER, {"Effect": "Allow", "Action": ["iam:*", "organizations:Describe*"], "Resource": "*"}],
    # the IAM half written on every IAM resource
    [{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"},
     {"Effect": "Allow", "Action": "iam:*", "Resource": "arn:aws:iam::*:*"}],
    [{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"},
     {"Effect": "Allow", "Action": "iam:*", "Resource": "arn:aws:iam::123456789012:*"}],
])
def test_split_administrator(statements):
    assert _iam_018(_role("r", *statements)) == [ADMIN]


@pytest.mark.parametrize("statements", [
    [POWER_USER],
    [{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"},
     {"Effect": "Allow", "Action": "iam:*", "Resource": "arn:aws:iam::*:role/*"}],   # roles only
    [{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"},
     {"Effect": "Allow", "Action": "iam:Get*", "Resource": "*"}],
])
def test_not_administrator(statements):
    assert _iam_018(_role("r", *statements)) != [ADMIN]


def _rds015(subs, instances=("db1",)):
    from kosty.providers.aws.services.rds import check_no_event_subscription as mod

    def items(client, op, key, **kw):
        return iter({"describe_db_instances": [{"DBInstanceIdentifier": i, "Engine": "mysql"} for i in instances],
                     "describe_event_subscriptions": subs}[op])
    with patch.object(mod, "iter_items", side_effect=items), patch.object(mod, "get_account_id", return_value="1"):
        with collect_contained_errors("aws-rds-015", "us-east-1") as errors:
            findings = mod.check_no_event_subscription(session=MagicMock(), region="us-east-1")
    assert errors.messages == []
    return findings


def _sub(categories, **extra):
    return dict({"SourceType": "db-instance", "Enabled": True, "Status": "active",
                 "EventCategoriesList": categories}, **extra)


def test_rds015_categories_add_up_across_subscriptions():
    """Bug (lot 103): [maintenance] + [configuration change, failure] was "No subscription"."""
    assert _rds015([_sub(["maintenance"]), _sub(["configuration change", "failure"])]) == []


def test_rds015_says_what_is_missing():
    [finding] = _rds015([_sub(["backup"])])
    assert finding.issue == ("RDS event subscriptions miss configuration change, failure, maintenance events"
                             " for 1 of 1 instance(s)")


@pytest.mark.parametrize("sub", [
    _sub([], SourceIdsList=["other-db"]),          # covers another instance only
    _sub([], Status="topic-not-exist"),            # cannot deliver
    _sub([], Status="no-permission"),
])
def test_rds015_subscriptions_that_do_not_cover(sub):
    assert _rds015([sub])


def test_rds015_no_instances_no_finding():
    assert _rds015([], instances=()) == []


def test_cloudtrail_read_and_write_on_two_trails_risk_text():
    """Bug: ReadOnly + WriteOnly trails said control-plane activity "is not recorded"."""
    a = {"Name": "a", "TrailARN": "a", "IsMultiRegionTrail": True, "HomeRegion": "us-east-1"}
    b = {"Name": "b", "TrailARN": "b", "IsMultiRegionTrail": True, "HomeRegion": "us-east-1"}
    findings, errors = _ct([a, b], {"a": {"EventSelectors": [{"ReadWriteType": "ReadOnly"}]},
                                    "b": {"EventSelectors": [{"ReadWriteType": "WriteOnly"}]}})
    [finding] = findings
    assert "No single trail records both" in finding.risk and errors == []


def test_cloudtrail_selectors_read_once_per_trail():
    a = {"Name": "a", "TrailARN": "a", "IsMultiRegionTrail": True, "HomeRegion": "us-east-1"}
    from kosty.providers.aws.services.cloudtrail import check_not_enabled as mod
    ct = MagicMock()
    ct.describe_trails.return_value = {"trailList": [a]}
    ct.get_trail_status.return_value = {"IsLogging": True}
    ct.get_event_selectors.return_value = {"EventSelectors": [{"ReadWriteType": "ReadOnly"}]}
    session = MagicMock()
    session.client.return_value = ct
    with patch.object(mod, "get_account_id", return_value="1"):
        with collect_contained_errors("aws-cloudtrail-001", "us-east-1"):
            mod.check_not_enabled(session=session, region="us-east-1")
    assert ct.get_event_selectors.call_count == 1
