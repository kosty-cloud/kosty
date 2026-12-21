"""Regression tests for lot 103 (3.13.1, 27th audit): admin across statements,
cloudtrail-001 selectors, rds-015."""

from unittest.mock import MagicMock, patch

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.test_regress_lot20_security_high import _role
from tests.test_regress_lot43_security import _iam_018
from tests.test_regress_lot101_core import _ct

ADMIN = "Role has full administrator access (every escalation path)"


@pytest.mark.parametrize("statements", [
    [{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}, {"Effect": "Allow", "Action": "iam:*", "Resource": "*"}],
    [{"Effect": "Allow", "NotAction": ["iam:*", "sts:*"], "Resource": "*"},
     {"Effect": "Allow", "Action": ["iam:*", "sts:*"], "Resource": "*"}],
])
def test_admin_split_across_statements(statements):
    """Bug: NotAction iam:* plus Allow iam:* is every action: 21 separate paths
    instead of ADMIN, and iam-008 (admin without MFA) never flagged the user."""
    assert _iam_018(_role("r", *statements)) == [ADMIN]


def test_power_user_alone_is_not_admin():
    assert _iam_018(_role("r", {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"})) != [ADMIN]


MULTI = {"Name": "m", "TrailARN": "arn:aws:cloudtrail:us-east-1:1:trail/m", "IsMultiRegionTrail": True,
         "HomeRegion": "us-east-1"}


@pytest.mark.parametrize("selectors,flagged", [
    ({"AdvancedEventSelectors": [
        {"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}, {"Field": "readOnly", "Equals": ["true"]}]},
        {"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}, {"Field": "readOnly", "Equals": ["false"]}]}]},
     False),
    ({"EventSelectors": [{"ReadWriteType": "ReadOnly"}, {"ReadWriteType": "WriteOnly"}]}, False),
    ({"EventSelectors": [{"ReadWriteType": "ReadOnly"}]}, True),
])
def test_read_and_write_across_selectors(selectors, flagged):
    """Bug (lot 100): read and write split over two selectors was a false HIGH."""
    findings, _ = _ct([MULTI], {MULTI["TrailARN"]: selectors})
    assert bool(findings) is flagged


def test_read_only_multi_region_trail_is_named():
    single = {"Name": "s", "TrailARN": "s", "IsMultiRegionTrail": False, "HomeRegion": "us-east-1"}
    findings, _ = _ct([MULTI, single], {MULTI["TrailARN"]: {"EventSelectors": [{"ReadWriteType": "ReadOnly"}]}, "s": {}})
    [finding] = findings
    assert finding.resource_id == "m" and finding.arn == MULTI["TrailARN"]


@pytest.mark.parametrize("clusters,subs,flagged", [
    ([{"DBClusterIdentifier": "docs", "Engine": "docdb"}], [], False),
    ([{"DBClusterIdentifier": "a", "Engine": "aurora-mysql"}],
     [{"SourceType": "db-instance", "Enabled": True, "EventCategoriesList": ["backup"]}], True),
    ([{"DBClusterIdentifier": "a", "Engine": "aurora-mysql"}],
     [{"SourceType": "db-instance", "Enabled": True,
       "EventCategoriesList": ["maintenance", "configuration change", "failure"]}], False),
    ([{"DBClusterIdentifier": "a", "Engine": "aurora-mysql"}],
     [{"SourceType": "db-instance", "Enabled": True, "EventCategoriesList": []}], False),
])
def test_rds_015(clusters, subs, flagged):
    from kosty.providers.aws.services.rds import check_no_event_subscription as mod

    def items(client, op, key, **kw):
        # lot 107: instance events concern instances (each cluster has one here)
        instances = [{"DBInstanceIdentifier": c["DBClusterIdentifier"] + "-1", "Engine": c["Engine"]} for c in clusters]
        return iter({"describe_db_instances": instances, "describe_db_clusters": clusters,
                     "describe_event_subscriptions": subs}[op])
    with patch.object(mod, "iter_items", side_effect=items), patch.object(mod, "get_account_id", return_value="1"):
        with collect_contained_errors("aws-rds-015", "us-east-1"):
            assert bool(mod.check_no_event_subscription(session=MagicMock(), region="us-east-1")) is flagged
