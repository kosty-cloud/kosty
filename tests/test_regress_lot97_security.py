"""Regression tests for lot 97 (3.13.1, 25th audit): IAM model (fourth
harness, 50,620 cases), iam-009, cloudtrail-001."""

from unittest.mock import MagicMock, patch

import pytest

from tests.test_regress_lot20_security_high import _role
from tests.test_regress_lot25_iam import _iam_014_015
from tests.test_regress_lot43_security import _iam_018
from tests.test_regress_lot93_security import _iam_018_user, _user

ALL = {"Effect": "Allow", "Action": "*", "Resource": "*"}
ADMIN = "Role has full administrator access (every escalation path)"


@pytest.mark.parametrize("resource", ["arn:aws:", "arn:aws::*:*:*", "arn:aws-cn:"])
def test_empty_service_field_matches_nothing(resource):
    """Bug (lot 93): arn:aws: completed to arn:aws::*:*:* was "every ARN":
    a Deny on it hid an administrator; an Allow NotResource on it gave nothing."""
    assert _iam_018(_role("r", ALL, {"Effect": "Deny", "Action": "*", "Resource": resource})) == [ADMIN]
    assert _iam_018(_role("r", {"Effect": "Allow", "Action": "*", "NotResource": resource})) == [ADMIN]
    assert _iam_014_015("check_passrole_permissions", ALL, {"Effect": "Deny", "Action": "*", "Resource": resource})


SELF = {"Effect": "Allow", "Action": ["iam:PutUserPolicy", "iam:AttachUserPolicy"],
        "Resource": "arn:aws:iam::123456789012:user/${aws:username}"}


@pytest.mark.parametrize("resource", ["arn:aws:iam::*:user/alice*", "arn:aws:iam::*:user/${aws:username}*",
                                      "arn:aws:iam::*:user/?????"])
def test_wildcard_deny_matching_the_own_user(resource):
    deny = {"Effect": "Deny", "Action": "iam:*", "Resource": resource}
    assert _iam_018_user(_user("alice", SELF, deny)) == []


def test_r_star_covers_every_role():
    deny = {"Effect": "Deny", "Action": ["iam:PassRole", "sts:AssumeRole"], "Resource": "arn:aws:iam::*:r*"}
    issues = _iam_018(_role("r", ALL, deny))
    assert ADMIN not in issues
    assert not any(i.endswith(("via AssumeRoleWildcard", "via PassRole+Lambda", "via PassRole+EC2")) for i in issues)


@pytest.mark.parametrize("resource", ["arn:aws:iam::", "arn:aws:", "arn:"])
def test_iam_009_arns_matching_nothing(resource):
    from kosty.providers.aws.services.iam.check_wildcard_policies import _wildcard_finding
    assert _wildcard_finding({"Statement": [{"Effect": "Allow", "Action": "iam:CreateAccessKey",
                                             "Resource": resource}]})[0] is None


def test_iam_009_quotes_the_arn_as_written():
    from kosty.providers.aws.services.iam.check_wildcard_policies import _wildcard_finding
    level, predicate = _wildcard_finding({"Statement": [{"Effect": "Allow", "Action": "iam:CreateAccessKey",
                                                         "Resource": "arn:aws:iam"}]})
    assert level == "high" and "arn:aws:iam:*:*:*" not in predicate


# --------------------------------------------------------------------------
# cloudtrail-001: data events only
# --------------------------------------------------------------------------

@pytest.mark.parametrize("selectors,flagged", [
    ({"EventSelectors": [{"IncludeManagementEvents": False, "DataResources": [{"Type": "AWS::S3::Object"}]}]}, True),
    ({"EventSelectors": [{"IncludeManagementEvents": True, "ReadWriteType": "All"}]}, False),
    ({"AdvancedEventSelectors": [{"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}]}]}, False),
    ({"AdvancedEventSelectors": [{"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Data"]}]}]}, True),
])
def test_cloudtrail_management_events(selectors, flagged):
    from kosty.providers.aws.error_utils import collect_contained_errors
    from kosty.providers.aws.services.cloudtrail import check_not_enabled as mod
    ct = MagicMock()
    ct.describe_trails.return_value = {"trailList": [{"Name": "t", "TrailARN": "arn:aws:cloudtrail:us-east-1:1:trail/t",
                                                      "IsMultiRegionTrail": True, "HomeRegion": "us-east-1"}]}
    ct.get_trail_status.return_value = {"IsLogging": True}
    ct.get_event_selectors.return_value = selectors
    session = MagicMock()
    session.client.return_value = ct
    with patch.object(mod, "get_account_id", return_value="1"):
        with collect_contained_errors("aws-cloudtrail-001", "us-east-1"):
            findings = mod.check_not_enabled(session=session, region="us-east-1")
    assert bool(findings) is flagged
    if flagged:
        assert "no read and write management events" in findings[0].issue   # lot 100 wording


def test_userid_variable_is_not_the_user_name():
    deny = {"Effect": "Deny", "Action": "iam:*", "Resource": "arn:aws:iam::*:user/${aws:userid}"}
    assert _iam_018_user(_user("alice", SELF, deny)) == ["AttachUserPolicy", "PutUserPolicy"]
