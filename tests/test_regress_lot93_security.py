"""Regression tests for lot 93 (3.13.1, 24th audit): IAM model (third harness,
42,068 cases) and lambda-002 versions."""

import json
from unittest.mock import MagicMock, patch

import pytest

from tests.test_regress_lot20_security_high import _role
from tests.test_regress_lot25_iam import _iam_014_015
from tests.test_regress_lot43_security import _iam_018

OWN = "123456789012"
ALL = {"Effect": "Allow", "Action": "*", "Resource": "*"}
ADMIN = "Role has full administrator access (every escalation path)"


def _user(name, *statements, path="/"):
    arn = f"arn:aws:iam::{OWN}:user{path}{name}"
    return {"UserName": name, "Arn": arn, "Path": path, "UserId": "AIDAXXXXXXXXXXXXXXXX",
            "UserPolicyList": [{"PolicyName": "p", "PolicyDocument": {"Version": "2012-10-17",
                                                                      "Statement": list(statements)}}],
            "AttachedManagedPolicies": [], "GroupList": []}


def _iam_018_user(detail):
    from kosty.providers.aws.services.iam import _permissions as P
    from kosty.providers.aws.services.iam.check_privilege_escalation import ESCALATION_PATTERNS, _matches

    class Snap:
        def user_groups(self, d):
            return []

        def policy_document(self, arn):
            return None
    perms = P.permissions_from_snapshot(Snap(), "User", detail, None)
    if P.grants_everything(perms):
        return ["ADMIN"]
    return sorted(n for n, p in ESCALATION_PATTERNS.items() if _matches(perms, p))


# --------------------------------------------------------------------------
# 1. "Every resource of a type" decided by structure (lot 91 regression)
# --------------------------------------------------------------------------

@pytest.mark.parametrize("pattern", ["role/*-*", "role/*e*", "role/*a*"])
def test_deny_on_some_roles_is_not_every_role(pattern):
    """Bug: two sample names containing "-", "a", "e" made role/*-* "every
    role": a Deny on it removed every PassRole path (role admin remains)."""
    deny = {"Effect": "Deny", "Action": "iam:PassRole", "Resource": f"arn:aws:iam::*:{pattern}"}
    assert _iam_018(_role("r", ALL, deny)) == [ADMIN]
    assert _iam_014_015("check_passrole_permissions", ALL, deny) != []


@pytest.mark.parametrize("name,kinds", [("role/*", ["role"]), ("role*", ["role"]), ("role/?*", ["role"]),
                                        ("*", None), ("*/*", None), ("?*", None), ("role/*-*", []),
                                        ("role/*/*", [])])
def test_covered_iam_kinds_structure(name, kinds):
    from kosty.providers.aws.services.iam._permissions import _covered_iam_kinds
    assert _covered_iam_kinds(name) == kinds


def test_allow_on_names_with_a_dash_grants_on_roles():
    allow = {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "arn:aws:iam::*:*-*"}
    assert "Role can escalate via AssumeRoleWildcard" in _iam_018(_role("r", allow))


# --------------------------------------------------------------------------
# 2. Empty region / account fields match no EC2 / Lambda / Glue ... ARN
# --------------------------------------------------------------------------

@pytest.mark.parametrize("resource,path", [
    ("arn:aws:ec2:*::instance/*", "Role can escalate via PassRole+EC2"),
    ("arn:aws:lambda:*::function:*", "Role can escalate via PassRole+Lambda"),
    ("arn:aws:lambda::*:function:*", "Role can escalate via PassRole+Lambda"),
])
def test_deny_with_an_empty_field_matches_nothing(resource, path):
    allow = {"Effect": "Allow", "Action": ["iam:PassRole", "ec2:*", "lambda:*"], "Resource": "*"}
    assert path in _iam_018(_role("r", allow, {"Effect": "Deny", "Action": "*", "Resource": resource}))


def test_bedrock_foundation_models_keep_their_empty_account():
    from kosty.providers.aws.services.bedrock.check_shadow_ai import _ai_grant  # noqa: F401
    deny = {"Effect": "Deny", "Action": "*", "NotResource": "arn:aws:bedrock:*::foundation-model/*"}
    allow = {"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": "*"}
    from kosty.providers.aws.services.iam import _permissions as P
    detail = {"Arn": f"arn:aws:iam::{OWN}:role/r", "RolePolicyList": [
        {"PolicyName": "p", "PolicyDocument": {"Version": "2012-10-17", "Statement": [allow, deny]}}],
        "AttachedManagedPolicies": []}

    class Snap:
        def user_groups(self, d):
            return []

        def policy_document(self, arn):
            return None
    perms = P.permissions_from_snapshot(Snap(), "Role", detail, None)
    assert perms.allows("bedrock:invokemodel")


# --------------------------------------------------------------------------
# 3. The user's own ARN named literally; incomplete ARNs
# --------------------------------------------------------------------------

@pytest.mark.parametrize("resource", [f"arn:aws:iam::{OWN}:user/alice", "arn:aws:iam::*:user/alice"])
def test_own_user_named_literally(resource):
    """Bug: only user/${aws:username} was the own user: PutUserPolicy on
    one's own ARN gave no finding."""
    statement = {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": resource}
    assert "PutUserPolicy" in _iam_018_user(_user("alice", statement))


def test_incomplete_arn_is_completed():
    statement = {"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances"], "Resource": ["arn:aws:iam", "arn:aws:ec2"]}
    assert "Role can escalate via PassRole+EC2" in _iam_018(_role("r", statement))
    from kosty.providers.aws.services.iam.check_wildcard_policies import _wildcard_finding
    assert _wildcard_finding({"Statement": [{"Effect": "Allow", "Action": "iam:CreateAccessKey",
                                             "Resource": "arn:aws:iam"}]})[0] == "high"


# --------------------------------------------------------------------------
# 4. lambda-002: published versions have their own policy
# --------------------------------------------------------------------------

def test_public_policy_on_a_published_version():
    from kosty.providers.aws.error_utils import collect_contained_errors
    from kosty.providers.aws.services.lambda_func import check_functions as mod
    lam = MagicMock()
    lam.get_paginator.return_value.paginate.return_value = [{"Functions": [
        {"FunctionName": "fn", "FunctionArn": "arn:aws:lambda:us-east-1:1:function:fn"}]}]
    public = json.dumps({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "lambda:InvokeFunction",
                                        "Resource": "*"}]})
    lam.get_policy.side_effect = lambda **kw: {"Policy": public if kw.get("Qualifier") == "3" else "{}"}

    def items(client, op, key, **kw):
        return iter([] if op == "list_aliases" else
                    [{"Version": "$LATEST"}, {"Version": "3", "FunctionArn": "arn:aws:lambda:us-east-1:1:function:fn:3"}])
    session = MagicMock()
    session.client.return_value = lam
    with patch.object(mod, "iter_items", side_effect=items), patch.object(mod, "get_account_id", return_value="1"):
        with collect_contained_errors("aws-lambda-002", "us-east-1"):
            [finding] = mod.check_public_functions(session=session, region="us-east-1")
    assert finding.resource_id == "fn:3" and "(version 3)" in finding.issue
