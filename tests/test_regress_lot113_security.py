"""Regression tests for lot 113 (3.13.1, 30th audit): split administrators
with a NotResource base or a per-type IAM half; iam-018 --deep keeps paths
that need a request value."""

from unittest.mock import MagicMock, patch

import pytest

from tests.test_regress_lot20_security_high import _role
from tests.test_regress_lot43_security import _iam_018

ADMIN = "Role has full administrator access (every escalation path)"
POWER = {"Effect": "Allow", "NotAction": ["iam:*", "organizations:*", "account:*"], "Resource": "*"}
NOT_IAM = {"Effect": "Allow", "Action": "*", "NotResource": "arn:aws:iam::*:*"}
TYPED = ["arn:aws:iam::*:role/*", "arn:aws:iam::*:user/*", "arn:aws:iam::*:group/*", "arn:aws:iam::*:policy/*",
         "arn:aws:iam::*:instance-profile/*"]


@pytest.mark.parametrize("statements", [
    # regression of 3.13.1: everything outside IAM + iam:* (3.13.0 said admin)
    [NOT_IAM, {"Effect": "Allow", "Action": "iam:*", "Resource": "*"}],
    [NOT_IAM, {"Effect": "Allow", "Action": "iam:*", "Resource": "arn:aws:iam::*:*"}],
    [{"Effect": "Allow", "NotAction": "s3:*", "NotResource": "arn:aws:iam::*:*"},
     {"Effect": "Allow", "Action": ["iam:*", "s3:*"], "Resource": "*"}],
    # the IAM half written per resource type
    [POWER, {"Effect": "Allow", "Action": "iam:*", "Resource": TYPED}],
    [POWER, {"Effect": "Allow", "Action": "iam:*", "Resource": ["arn:aws:iam::*:role/*", "arn:aws:iam::*:user/*"]}],
    [{"Effect": "Allow", "NotAction": "iam:PassRole", "Resource": "*"},
     {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "arn:aws:iam::*:role/*"}],
])
def test_split_administrator(statements):
    assert _iam_018(_role("r", *statements)) == [ADMIN]


@pytest.mark.parametrize("statements", [
    [NOT_IAM],                                                                       # IAM writes not granted
    [NOT_IAM, {"Effect": "Allow", "Action": "iam:*", "Resource": "arn:aws:iam::*:role/*"}],   # users missing
    [POWER, {"Effect": "Allow", "Action": "iam:*", "Resource": ["arn:aws:iam::*:role/app-*", "arn:aws:iam::*:user/*"]}],
    [POWER, {"Effect": "Allow", "Action": "iam:*", "Resource": "arn:aws:iam::*:*-admin"}],
    [{"Effect": "Allow", "NotAction": "iam:PassRole", "Resource": "*"},
     {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "arn:aws:iam::*:role/svc/*"}],
    [{"Effect": "Allow", "Action": "iam:*", "Resource": TYPED}],                    # no base statement
    [POWER, {"Effect": "Allow", "Action": "iam:*", "Resource": TYPED},
     {"Effect": "Deny", "Action": "iam:PutRolePolicy", "Resource": "*"}],           # a write denied
])
def test_not_administrator(statements):
    assert _iam_018(_role("r", *statements)) != [ADMIN]


def test_typed_half_other_account_is_not_admin():
    assert _iam_018(_role("r", POWER, {"Effect": "Allow", "Action": "iam:*",
                                       "Resource": [t.replace("::*:", "::999999999999:") for t in TYPED]})) != [ADMIN]


@pytest.mark.parametrize("statements", [
    [NOT_IAM, {"Effect": "Allow", "Action": "iam:*", "Resource": "*"}],
    [POWER, {"Effect": "Allow", "Action": "iam:*", "Resource": TYPED}],
])
def test_iam008_flags_the_split_administrator_user(statements):
    """End to end: iam-008 missed these users without MFA."""
    from tests.test_regress_lot25_iam import _user
    from tests.test_regress_lot32_high import _iam_008
    assert _iam_008(_user("alice", *statements)) == ["alice"]


# --------------------------------------------------------------------------
# --deep: SimulatePrincipalPolicy with the path's iam:PassedToService
# --------------------------------------------------------------------------

def _simulate(results):
    from kosty.providers.aws.services.iam.check_privilege_escalation import ESCALATION_PATTERNS, _simulate
    iam = MagicMock()
    iam.simulate_principal_policy.return_value = {"EvaluationResults": results}
    return _simulate(iam, "arn:aws:iam::1:role/r", ESCALATION_PATTERNS["PassRole+Lambda"]), iam


def test_deep_passes_the_service_the_role_is_passed_to():
    confirmed, iam = _simulate([{"EvalActionName": "iam:PassRole", "EvalDecision": "allowed"}])
    assert confirmed is True
    entries = iam.simulate_principal_policy.call_args.kwargs["ContextEntries"]
    assert entries == [{"ContextKeyName": "iam:PassedToService", "ContextKeyValues": ["lambda.amazonaws.com"],
                        "ContextKeyType": "string"}]


def test_deep_keeps_a_path_denied_for_want_of_a_request_value():
    """Bug: an MFA-conditioned grant was an implicit deny in the simulation:
    the path was dropped with --deep."""
    confirmed, _ = _simulate([{"EvalActionName": "iam:PassRole", "EvalDecision": "implicitDeny",
                               "MissingContextValues": ["aws:MultiFactorAuthPresent"]}])
    assert confirmed is None


def test_deep_drops_a_path_really_denied():
    confirmed, _ = _simulate([{"EvalActionName": "iam:PassRole", "EvalDecision": "explicitDeny"}])
    assert confirmed is False


def test_deep_without_passed_to_has_no_context():
    from kosty.providers.aws.services.iam.check_privilege_escalation import ESCALATION_PATTERNS, _simulate
    iam = MagicMock()
    iam.simulate_principal_policy.return_value = {"EvaluationResults": [{"EvalDecision": "allowed"}]}
    _simulate(iam, "arn:aws:iam::1:role/r", ESCALATION_PATTERNS["CreateAccessKey"])
    assert "ContextEntries" not in iam.simulate_principal_policy.call_args.kwargs


# --------------------------------------------------------------------------
# Pre-merge review of lot 113
# --------------------------------------------------------------------------

@pytest.mark.parametrize("noop", [
    {"Effect": "Allow", "Action": "*", "NotResource": "*"},
    {"Effect": "Allow", "Action": "*", "NotResource": "arn:*:*:*:*:*"},
    {"Effect": "Allow", "NotAction": "sts:Assume*", "NotResource": "*"},
])
def test_a_base_that_allows_nothing_is_no_base(noop):
    """Review: NotResource "*" leaves no resource: it made iam:* on * an administrator."""
    assert _iam_018(_role("r", noop, {"Effect": "Allow", "Action": "iam:*", "Resource": "*"})) != [ADMIN]


def test_notresource_base_needs_every_action():
    """Allow s3:* NotResource iam is no base: only Action '*' (or NotAction) is."""
    assert _iam_018(_role("r", {"Effect": "Allow", "Action": "s3:*", "NotResource": "arn:aws:iam::*:*"},
                          {"Effect": "Allow", "Action": "iam:*", "Resource": "*"})) != [ADMIN]


def test_other_partition_types_do_not_count():
    """Review: aws-cn typed ARNs recorded the types, the app-* ARNs the services."""
    resources = ["arn:aws-cn:iam::*:role/*", "arn:aws-cn:iam::*:user/*", "arn:aws:iam::*:role/app-*",
                 "arn:aws:iam::*:user/app-*"]
    assert _iam_018(_role("r", POWER, {"Effect": "Allow", "Action": "iam:*", "Resource": resources})) != [ADMIN]
    assert _iam_018(_role("r", POWER, {"Effect": "Allow", "Action": "iam:*",
                                       "Resource": ["arn:aws-cn:iam::*:*", "arn:aws:iam::*:*-admin"]})) != [ADMIN]


def test_mixed_accounts_in_typed_resources():
    resources = ["arn:aws:iam::999999999999:role/*", "arn:aws:iam::*:role/app-*", "arn:aws:iam::*:user/*"]
    assert _iam_018(_role("r", POWER, {"Effect": "Allow", "Action": "iam:*", "Resource": resources})) != [ADMIN]


def test_own_account_typed_grants():
    from tests.aws_stubs import ACCOUNT_ID
    own = [t.replace("::*:", f"::{ACCOUNT_ID}:") for t in TYPED]
    assert _iam_018(_role("r", POWER, {"Effect": "Allow", "Action": "iam:*", "Resource": own})) == [ADMIN]


def test_deep_drops_a_path_with_one_action_plainly_denied():
    """Review: one denied action without missing values denies the path, even if
    another one only lacks a request value."""
    confirmed, _ = _simulate([{"EvalActionName": "iam:PassRole", "EvalDecision": "allowed"},
                              {"EvalActionName": "lambda:CreateFunction", "EvalDecision": "explicitDeny"},
                              {"EvalActionName": "lambda:InvokeFunction", "EvalDecision": "implicitDeny",
                               "MissingContextValues": ["aws:MultiFactorAuthPresent"]}])
    assert confirmed is False


def test_deep_implicit_deny_alone_is_inconclusive():
    """Audit 32 (lot 130): implicit denies on resource "*" do not show the path is closed."""
    confirmed, _ = _simulate([{"EvalActionName": "iam:PassRole", "EvalDecision": "allowed"},
                              {"EvalActionName": "lambda:CreateFunction", "EvalDecision": "implicitDeny"}])
    assert confirmed is None


def test_deep_ignores_missing_values_of_allowed_actions():
    confirmed, _ = _simulate([{"EvalActionName": "iam:PassRole", "EvalDecision": "allowed",
                               "MissingContextValues": ["aws:SourceIp"]},
                              {"EvalActionName": "lambda:CreateFunction", "EvalDecision": "explicitDeny"}])
    assert confirmed is False


def test_deep_simulation_error_is_inconclusive():
    from kosty.providers.aws.services.iam.check_privilege_escalation import ESCALATION_PATTERNS, _simulate
    iam = MagicMock()
    iam.simulate_principal_policy.side_effect = RuntimeError("AccessDenied")
    assert _simulate(iam, "arn:aws:iam::1:role/r", ESCALATION_PATTERNS["PassRole+Lambda"]) is None


# --------------------------------------------------------------------------
# Pre-merge review of lot 113, round 2
# --------------------------------------------------------------------------

@pytest.mark.parametrize("not_action", ["*", "*:*", ["s3:*", "*"], "?*", "**", "*:?*"])
@pytest.mark.parametrize("resource_key,resource", [("NotResource", "arn:aws:iam::*:*"), ("Resource", "*")])
def test_notaction_everything_is_no_base(not_action, resource_key, resource):
    """NotAction "*" allows nothing: with iam:* on * it is no administrator."""
    base = {"Effect": "Allow", "NotAction": not_action, resource_key: resource}
    assert _iam_018(_role("r", base, {"Effect": "Allow", "Action": "iam:*", "Resource": "*"})) != [ADMIN]


def test_mixed_notresource_with_star_is_no_base():
    noop = {"Effect": "Allow", "Action": "*", "NotResource": ["*", "arn:aws:iam::*:*"]}
    assert _iam_018(_role("r", noop, {"Effect": "Allow", "Action": "iam:*", "Resource": "*"})) != [ADMIN]


def test_iam_half_on_every_partition_pattern():
    assert _iam_018(_role("r", POWER, {"Effect": "Allow", "Action": "iam:*", "Resource": "arn:*:iam::*:*"})) == [ADMIN]


def test_china_principal_with_its_own_and_other_partition():
    """A principal in aws-cn: arn:aws-cn IAM ARNs are its own, arn:aws ones are not."""
    import json as _json
    from tests.test_regress_lot43_security import _iam_018 as run
    role = _role("r", POWER, {"Effect": "Allow", "Action": "iam:*", "Resource": "arn:aws-cn:iam::*:role/*"},
                 {"Effect": "Allow", "Action": "iam:*", "Resource": ["arn:aws-cn:iam::*:user/*", "arn:aws-cn:iam::*:group/*",
                                                                     "arn:aws-cn:iam::*:policy/*",
                                                                     "arn:aws-cn:iam::*:instance-profile/*"]})
    china = _json.loads(_json.dumps(role).replace("arn:aws:iam::", "arn:aws-cn:iam::"))
    china["Arn"] = role["Arn"].replace("arn:aws:", "arn:aws-cn:")
    assert run(china) == [ADMIN]
    assert run(role) != [ADMIN]   # the same grants seen from the aws partition


def test_deep_allowed_plus_missing_value_is_inconclusive():
    confirmed, _ = _simulate([{"EvalActionName": "iam:PassRole", "EvalDecision": "allowed"},
                              {"EvalActionName": "lambda:CreateFunction", "EvalDecision": "implicitDeny",
                               "MissingContextValues": ["aws:MultiFactorAuthPresent"]}])
    assert confirmed is None


def test_deep_empty_evaluation_is_not_a_confirmation():
    confirmed, _ = _simulate([])
    assert confirmed is None


def test_notaction_excluding_some_services_is_a_base():
    """Round 3: two exclusions that do not cover every action leave a base."""
    base = {"Effect": "Allow", "NotAction": ["a*", "z*"], "Resource": "*"}
    assert _iam_018(_role("r", base, {"Effect": "Allow", "Action": "iam:*", "Resource": "*"})) == [ADMIN]
