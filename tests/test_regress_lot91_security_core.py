"""Regression tests for lot 91 (3.13.1, 23rd audit): IAM model (checked against
the 48,028 + 56,088-case differential harnesses), public exposure, messages."""

from unittest.mock import MagicMock, patch

import pytest

from tests.test_regress_lot20_security_high import _role
from tests.test_regress_lot25_iam import _iam_014_015
from tests.test_regress_lot43_security import _iam_018

OWN, OTHER = "123456789012", "999999999999"
ALL = {"Effect": "Allow", "Action": "*", "Resource": "*"}
ADMIN = "Role has full administrator access (every escalation path)"
ASSUME = "Role can escalate via AssumeRoleWildcard"


# --------------------------------------------------------------------------
# 1. Typed Deny: the service's own separator, case-sensitive types
# --------------------------------------------------------------------------

@pytest.mark.parametrize("resource", ["arn:aws:iam::*:role:*", "arn:aws:iam::*:ROLE/*", "arn:aws:iam::*:Role*"])
def test_deny_matching_no_role_leaves_an_administrator(resource):
    """Bug (lot 87): role:* (roles are role/<name>) and ROLE/* (ARNs are
    case-sensitive) were "every role": no administrator, no AssumeRole."""
    assert _iam_018(_role("r", ALL, {"Effect": "Deny", "Action": "*", "Resource": resource})) == [ADMIN]


@pytest.mark.parametrize("resource,lost", [
    ("arn:aws:lambda:*:*:function/?*", None), ("arn:aws:ec2:*:*:instance:*", None),
    ("arn:aws:lambda:*:*:function:*", "Role can escalate via PassRole+Lambda"),
])
def test_typed_deny_separator_per_service(resource, lost):
    allow = {"Effect": "Allow", "Action": ["iam:PassRole", "lambda:*", "ec2:*"], "Resource": "*"}
    issues = _iam_018(_role("r", allow, {"Effect": "Deny", "Action": "*", "Resource": resource}))
    if lost:
        assert lost not in issues
    else:
        assert "Role can escalate via PassRole+Lambda" in issues and "Role can escalate via PassRole+EC2" in issues


@pytest.mark.parametrize("resource", ["arn:aws:iam::*:*/*", "arn:aws:iam::*:?*"])
def test_deny_on_every_iam_resource_is_counted(resource):
    """Bug: Deny iam:* on */* or ?* (every IAM resource) still gave ADMIN."""
    issues = _iam_018(_role("r", ALL, {"Effect": "Deny", "Action": "iam:*", "Resource": resource}))
    assert ADMIN not in issues and not any("PassRole" in i or "Attach" in i for i in issues)


# --------------------------------------------------------------------------
# 2. Wildcard / own accounts in Deny
# --------------------------------------------------------------------------

def test_deny_on_a_wildcard_account_cancels_its_grant():
    allow = {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "arn:aws:iam::99*:role/*"}
    deny = {"Effect": "Deny", "Action": "sts:AssumeRole", "Resource": "arn:aws:iam::99*:*"}
    assert _iam_018(_role("r", allow, deny)) == []
    assert _iam_014_015("check_wildcard_assume_role", allow, deny) == []


def test_deny_on_own_roles_keeps_assume_role_into_other_accounts():
    """Bug: a Deny on this account's roles removed AssumeRole into 999...'s."""
    allow = {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": f"arn:aws:iam::{OTHER}:role/*"}
    deny = {"Effect": "Deny", "Action": "sts:AssumeRole", "Resource": f"arn:aws:iam::{OWN}:role/*"}
    assert _iam_018(_role("r", allow, deny)) == [ASSUME]


def test_explicit_own_account_allow_and_deny_cancel():
    allow = {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": f"arn:aws:iam::{OWN}:role/*"}
    deny = {"Effect": "Deny", "Action": "sts:AssumeRole", "Resource": f"arn:aws:iam::{OWN}:*"}
    assert _iam_018(_role("r", allow, deny)) == []


def test_deny_not_action_on_another_accounts_roles():
    allow = {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": f"arn:aws:iam::{OTHER}:role/*"}
    deny = {"Effect": "Deny", "NotAction": "bedrock:InvokeModel", "Resource": f"arn:aws:iam::{OTHER}:*"}
    assert _iam_018(_role("r", allow, deny)) == []


# --------------------------------------------------------------------------
# 3. NotResource and empty accounts
# --------------------------------------------------------------------------

def test_deny_everything_but_some_objects_is_counted():
    """Bug: Deny * NotResource arn:aws:s3:::bucket/* (everything but one
    bucket's objects) was ignored: PassRole+Lambda reported."""
    allow = {"Effect": "Allow", "Action": ["iam:PassRole", "lambda:*"], "Resource": "*"}
    deny = {"Effect": "Deny", "Action": "*", "NotResource": "arn:aws:s3:::bucket/*"}
    assert _iam_018(_role("r", allow, deny)) == []


def test_allow_not_resource_users_gives_no_user_write():
    allow = {"Effect": "Allow", "Action": "iam:PutUserPolicy", "NotResource": "arn:aws:iam::*:user/*"}
    assert _iam_018(_role("r", allow)) == []


def test_allow_on_an_empty_iam_account_grants_nothing():
    allow = {"Effect": "Allow", "Action": ["iam:*", "sts:*"], "Resource": "arn:aws:iam:::*"}
    assert _iam_018(_role("r", allow)) == []


# --------------------------------------------------------------------------
# 4. Public exposure: a listener deleted meanwhile serves nothing
# --------------------------------------------------------------------------

def test_deleted_listener_is_not_unknown():
    from botocore.exceptions import ClientError
    from kosty.providers.aws.error_utils import collect_contained_errors
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    elb = MagicMock()
    elb.describe_rules.side_effect = ClientError({"Error": {"Code": "ListenerNotFound", "Message": "x"}}, "DescribeRules")
    listener = {"Protocol": "HTTP", "ListenerArn": "l",
                "DefaultActions": [{"Type": "redirect", "RedirectConfig": {"Protocol": "HTTPS"}}]}
    with collect_contained_errors("t", "us-east-1"):
        assert PublicExposureService._serves_in_clear(elb, listener) is False


# --------------------------------------------------------------------------
# 5. Refused plugins: no clean banner, wording, labels
# --------------------------------------------------------------------------

def test_banner_with_a_refused_plugin_is_not_clean(capsys):
    """Bug: strict mode with every plugin refused: "✅ Comprehensive scan
    completed! Total issues found: 0", exit 1."""
    from kosty.core.engine_scanner import _print_completion
    _print_completion("Comprehensive", 0, ["plugin loader: Refused all plugins in x (strict mode)"])
    out = capsys.readouterr().out
    assert "✅" not in out and "every plugin refused by the plugin loader (strict mode)" in out   # lot 98


def test_per_service_message_for_strict_mode(capsys):
    from kosty.cli.utils import _output_findings
    _output_findings([], "sqs", "console", None,
                     errors=["plugin loader: Refused all plugins in x (strict mode)",
                             "111111111111: account not scanned: AccessDenied"])
    out = capsys.readouterr().out
    assert "1 account(s), every plugin (refused by the plugin loader) could not run" in out


def test_profiles_summary_names_profiles_with_refused_plugins(capsys):
    from kosty.core.multi_profile_runner import MultiProfileRunner
    runner = MultiProfileRunner.__new__(MultiProfileRunner)
    runner.results = {"pa": {"status": "success", "errors": ["plugin loader: Integrity check failed: x.py"]},
                      "pb": {"status": "success", "errors": []}}
    summary = {"total_profiles": 2, "successful_profiles": 2, "failed_profiles": 0, "total_issues": 0,
               "total_savings": 0.0, "profiles": {}, "errors": {}}
    with patch.object(MultiProfileRunner, "_generate_summary", return_value=summary):
        runner.print_summary()
    assert "Incomplete: 1 profile(s) (pa)" in capsys.readouterr().out   # lot 98: every incomplete profile


def test_organization_lines_carry_the_profile_label():
    import inspect
    from kosty.core import engine_scanner
    source = inspect.getsource(engine_scanner)
    for text in ("Scan aborted due to access validation failure", "No account to scan in the organization",
                 "Organization access validation failed:", "Failed to list accounts", "service(s) excluded by config"):
        line = next(l for l in source.splitlines() if text in l)
        assert "{self.label}" in line, text


# --------------------------------------------------------------------------
# 6. Actions without resource-level permissions; account-less EC2 types
# --------------------------------------------------------------------------

def test_deny_on_every_arn_leaves_actions_without_resources():
    """arn:aws:*:*:*:* never matches the "*" of datapipeline:CreatePipeline."""
    deny = {"Effect": "Deny", "NotAction": "iam:PassRole", "Resource": "arn:aws:*:*:*:*"}
    assert _iam_018(_role("r", ALL, deny)) == ["Role can escalate via PassRole+DataPipeline"]


def test_allow_not_resource_every_arn_grants_actions_without_resources():
    allow = [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": f"arn:aws:iam::{OWN}:role/*"},
             {"Effect": "Allow", "Action": "*", "NotResource": "arn:aws:*:*:*:*"}]
    assert "Role can escalate via PassRole+DataPipeline" in _iam_018(_role("r", *allow))


def test_deny_on_images_of_an_account_matches_no_image():
    allow = {"Effect": "Allow", "Action": ["iam:PassRole", "ec2:*"], "Resource": "*"}
    deny = {"Effect": "Deny", "Action": "ec2:*", "Resource": f"arn:aws:ec2:*:{OWN}:image/*"}
    assert "Role can escalate via PassRole+EC2" in _iam_018(_role("r", allow, deny))
    deny_all = {"Effect": "Deny", "Action": "ec2:*", "Resource": "arn:aws:ec2:*::image/*"}
    assert "Role can escalate via PassRole+EC2" not in _iam_018(_role("r", allow, deny_all))
