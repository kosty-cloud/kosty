"""Regression tests for lot 100 (3.13.1, 26th audit): IAM leading wildcards,
cloudtrail-001 read / write events, rds-015, ARNs."""

from unittest.mock import MagicMock, patch

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.test_regress_lot20_security_high import _role
from tests.test_regress_lot43_security import _iam_018
from tests.test_regress_lot93_security import _iam_018_user, _user


# --------------------------------------------------------------------------
# 1. A leading wildcard can match every IAM type (lot 87 / 93 regression)
# --------------------------------------------------------------------------

@pytest.mark.parametrize("resource", ["arn:aws:iam::*:*alice", "arn:aws:iam::*:*/alice"])
def test_leading_wildcard_on_the_own_user(resource):
    statement = {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": resource}
    assert "PutUserPolicy" in _iam_018_user(_user("alice", statement))


@pytest.mark.parametrize("resource", ["arn:aws:iam::123456789012:*-exec", "arn:aws:iam::*:*Admin*"])
def test_leading_wildcard_on_roles(resource):
    statement = {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": resource}
    assert "Role can escalate via AssumeRoleWildcard" in _iam_018(_role("r", statement))


# --------------------------------------------------------------------------
# 2. cloudtrail-001: read AND write management events; errors recorded
# --------------------------------------------------------------------------

def _cloudtrail(selectors=None, error=None):
    from kosty.providers.aws.services.cloudtrail import check_not_enabled as mod
    ct = MagicMock()
    ct.describe_trails.return_value = {"trailList": [{"Name": "t", "TrailARN": "arn:aws:cloudtrail:us-east-1:1:trail/t",
                                                      "IsMultiRegionTrail": True, "HomeRegion": "us-east-1"}]}
    ct.get_trail_status.return_value = {"IsLogging": True}
    if error:
        ct.get_event_selectors.side_effect = error
    else:
        ct.get_event_selectors.return_value = selectors
    session = MagicMock()
    session.client.return_value = ct
    with patch.object(mod, "get_account_id", return_value="1"):
        with collect_contained_errors("aws-cloudtrail-001", "us-east-1") as errors:
            return mod.check_not_enabled(session=session, region="us-east-1"), errors.messages


@pytest.mark.parametrize("selectors,flagged", [
    ({"EventSelectors": [{"IncludeManagementEvents": True, "ReadWriteType": "ReadOnly"}]}, True),
    ({"EventSelectors": [{"IncludeManagementEvents": True, "ReadWriteType": "WriteOnly"}]}, True),
    ({"AdvancedEventSelectors": [{"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]},
                                                     {"Field": "readOnly", "Equals": ["true"]}]}]}, True),
    ({"EventSelectors": [{"IncludeManagementEvents": True}]}, False),
])
def test_read_only_trails_are_not_coverage(selectors, flagged):
    findings, _ = _cloudtrail(selectors)
    assert bool(findings) is flagged


def test_selector_errors_are_recorded():
    from botocore.exceptions import ClientError
    findings, messages = _cloudtrail(error=ClientError({"Error": {"Code": "ThrottlingException", "Message": "x"}},
                                                       "GetEventSelectors"))
    assert findings == [] and any("ThrottlingException" in m for m in messages)


# --------------------------------------------------------------------------
# 3. rds-015 only where RDS is used
# --------------------------------------------------------------------------

@pytest.mark.parametrize("instances,flagged", [([], False), ([{"DBInstanceIdentifier": "db", "Engine": "mysql"}], True),
                                               ([{"DBInstanceIdentifier": "g", "Engine": "neptune"}], False)])
def test_event_subscription_only_with_databases(instances, flagged):
    from kosty.providers.aws.services.rds import check_no_event_subscription as mod

    def items(client, op, key, **kw):
        return iter({"describe_db_instances": instances, "describe_db_clusters": [],
                     "describe_event_subscriptions": []}[op])
    with patch.object(mod, "iter_items", side_effect=items), patch.object(mod, "get_account_id", return_value="1"):
        with collect_contained_errors("aws-rds-015", "us-east-1"):
            findings = mod.check_no_event_subscription(session=MagicMock(), region="us-east-1")
    assert bool(findings) is flagged


# --------------------------------------------------------------------------
# 4. sqs-001 / apigateway findings carry an ARN
# --------------------------------------------------------------------------

def test_sqs_and_apigateway_arns():
    import inspect
    from kosty.providers.aws.services.apigateway import (check_custom_domain_no_tls12, check_no_authorization,
                                                          check_no_logging, check_no_waf)
    from kosty.providers.aws.services.sqs import check_no_encryption
    for module in (check_no_encryption, check_custom_domain_no_tls12, check_no_authorization, check_no_logging,
                   check_no_waf):
        assert "arn=" in inspect.getsource(module), module.__name__
