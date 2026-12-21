"""Regression tests: IAM policy parsing in the security checks.

Offline: IAM is driven through botocore Stubber (real response validation).
"""

import json
from datetime import datetime, timezone

import pytest

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS

CREATED = datetime(2025, 1, 1, tzinfo=timezone.utc)
USER_ARN = f"arn:aws:iam::{ACCOUNT_ID}:user/alice"


def _doc(*statements):
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


def _allow(action=None, resource="*", not_action=None):
    stmt = {"Effect": "Allow", "Resource": resource}
    if action is not None:
        stmt["Action"] = action
    if not_action is not None:
        stmt["NotAction"] = not_action
    return stmt


# --------------------------------------------------------------------------
# aws-iam-018 privilege escalation: action matching
# --------------------------------------------------------------------------

@pytest.mark.parametrize("granted,pattern", [
    ("iam:Put*", "PutUserPolicy"),
    ("iam:Attach*", "AttachRolePolicy"),
    ("iam:*Policy", "PutRolePolicy"),
    ("IAM:CREATEPOLICYVERSION", "CreatePolicyVersion"),
    ("iam:Create*", "CreateAccessKey"),
])
def test_partial_wildcards_match_escalation_patterns(granted, pattern):
    """Bug: only exact actions, 'svc:*' and '*' were recognised, so iam:Put*,
    iam:Attach* or iam:*Policy matched no escalation pattern."""
    from kosty.providers.aws.services.iam import check_privilege_escalation as mod
    perms = mod._Permissions()
    mod._extract(_doc(_allow(granted)), perms)
    assert mod._matches(perms, mod.ESCALATION_PATTERNS[pattern])


def test_not_action_grants_everything_else():
    """Bug: NotAction statements were ignored; Allow NotAction=[s3:*] on * grants
    every IAM action."""
    from kosty.providers.aws.services.iam import check_privilege_escalation as mod
    perms = mod._Permissions()
    mod._extract(_doc(_allow(not_action=["s3:*"])), perms)
    assert mod._matches(perms, mod.ESCALATION_PATTERNS["AttachUserPolicy"])
    excluded = mod._Permissions()
    mod._extract(_doc(_allow(not_action=["iam:*"])), excluded)
    assert not mod._matches(excluded, mod.ESCALATION_PATTERNS["AttachUserPolicy"])


def test_broad_resource_patterns_count():
    """Bug: only Resource '*' counted, so iam:PassRole on arn:aws:iam::*:role/* was missed."""
    from kosty.providers.aws.services.iam import check_privilege_escalation as mod
    perms = mod._Permissions()
    mod._extract(_doc(_allow(["iam:PassRole"], resource="arn:aws:iam::*:role/*"),
                      _allow(["ec2:RunInstances"])), perms)
    assert mod._matches(perms, mod.ESCALATION_PATTERNS["PassRole+EC2"])


def test_specific_resource_does_not_count():
    from kosty.providers.aws.services.iam import check_privilege_escalation as mod
    perms = mod._Permissions()
    mod._extract(_doc(_allow("iam:CreateAccessKey",
                             resource=f"arn:aws:iam::{ACCOUNT_ID}:user/alice")), perms)
    assert not mod._matches(perms, mod.ESCALATION_PATTERNS["CreateAccessKey"])


def test_deny_is_not_a_grant():
    from kosty.providers.aws.services.iam import check_privilege_escalation as mod
    perms = mod._Permissions()
    mod._extract(_doc({"Effect": "Deny", "Action": "*", "Resource": "*"}), perms)
    assert not mod._matches(perms, mod.ESCALATION_PATTERNS["AttachUserPolicy"])


def test_group_inline_policy_escalation_is_found():
    """Bug: group policies (inherited by users) were never read."""
    from kosty.providers.aws.services.iam.check_privilege_escalation import check_privilege_escalation
    aws = StubbedAWS().no_iam_authorization_details()  # per-resource path
    iam = aws.stub("iam")
    iam.add_response("list_users", {"Users": [{"UserName": "alice", "UserId": "AIDAALICEALICEALICE1",
                                               "Arn": USER_ARN, "Path": "/", "CreateDate": CREATED}]})
    iam.add_response("list_roles", {"Roles": []})
    iam.add_response("list_user_policies", {"PolicyNames": []}, {"UserName": "alice"})
    iam.add_response("list_attached_user_policies", {"AttachedPolicies": []}, {"UserName": "alice"})
    iam.add_response("list_groups_for_user", {"Groups": [{
        "GroupName": "ops", "GroupId": "AGPAOPSOPSOPSOPSOPS1", "Path": "/",
        "Arn": f"arn:aws:iam::{ACCOUNT_ID}:group/ops", "CreateDate": CREATED}]}, {"UserName": "alice"})
    iam.add_response("list_group_policies", {"PolicyNames": ["ops-inline"]}, {"GroupName": "ops"})
    iam.add_response("get_group_policy", {"GroupName": "ops", "PolicyName": "ops-inline",
                                          "PolicyDocument": _doc(_allow("iam:AttachUserPolicy"))},
                     {"GroupName": "ops", "PolicyName": "ops-inline"})
    iam.add_response("list_attached_group_policies", {"AttachedPolicies": []}, {"GroupName": "ops"})
    # a finding: its boundary is read (lot 179), none here
    iam.add_response("get_user", {"User": {"UserName": "alice", "UserId": "AIDAALICEALICEALICE1", "Arn": USER_ARN,
                                           "Path": "/", "CreateDate": CREATED}}, {"UserName": "alice"})
    with aws:
        findings = check_privilege_escalation(session=aws.session, region=aws.region)
    assert any("AttachUserPolicy" in f.issue and f.resource_id == "alice" for f in findings)


# --------------------------------------------------------------------------
# aws-iam-012 cross-account trust
# --------------------------------------------------------------------------

def _role(name, principal, condition=None):
    stmt = {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}
    if condition:
        stmt["Condition"] = condition
    return {"Path": "/", "RoleName": name, "RoleId": "AROA" + name.upper().ljust(17, "X"),
            "Arn": f"arn:aws:iam::{ACCOUNT_ID}:role/{name}", "CreateDate": CREATED,
            "AssumeRolePolicyDocument": _doc(stmt)}


def _run_trust(*roles):
    from kosty.providers.aws.services.iam.check_cross_account_no_external_id import \
        check_cross_account_no_external_id
    aws = StubbedAWS()
    aws.stub("iam").add_response("list_roles", {"Roles": list(roles)})
    with aws:
        return check_cross_account_no_external_id(session=aws.session, region=aws.region)


@pytest.mark.parametrize("principal", [{"AWS": "*"}, "*", {"AWS": ["111122223333", "*"]}])
def test_trust_policy_open_to_everyone_is_critical(principal):
    """Bug: Principal {"AWS": "*"} has no account id, so the statement was skipped:
    a role anyone in any account can assume produced no finding."""
    findings = _run_trust(_role("open", principal))
    assert len(findings) == 1
    assert findings[0].severity.value == "critical"


def test_open_trust_with_org_condition_is_not_flagged():
    findings = _run_trust(_role("org", {"AWS": "*"},
                                {"StringEquals": {"aws:PrincipalOrgID": "o-abc123"}}))
    assert findings == []


def test_service_principal_is_not_flagged():
    assert _run_trust(_role("svc", {"Service": "lambda.amazonaws.com"})) == []


# --------------------------------------------------------------------------
# aws-iam-009 wildcard policies
# --------------------------------------------------------------------------

def test_wildcard_policy_on_role_and_managed_policy():
    """Bug: aws-iam-009 only read user inline policies (roles, groups and
    customer-managed policies were never examined)."""
    from kosty.providers.aws.services.iam.check_wildcard_policies import check_wildcard_policies
    aws = StubbedAWS().no_iam_authorization_details()  # per-resource path
    iam = aws.stub("iam")
    iam.add_response("list_users", {"Users": []})
    iam.add_response("list_roles", {"Roles": [dict(_role("app", {"Service": "ec2.amazonaws.com"}))]})
    iam.add_response("list_role_policies", {"PolicyNames": ["god"]}, {"RoleName": "app"})
    iam.add_response("get_role_policy", {"RoleName": "app", "PolicyName": "god",
                                         "PolicyDocument": _doc(_allow("*"))},
                     {"RoleName": "app", "PolicyName": "god"})
    iam.add_response("list_groups", {"Groups": []})
    iam.add_response("list_policies", {"Policies": [{
        "PolicyName": "cm-admin", "PolicyId": "ANPACMADMINCMADMIN12",
        "Arn": f"arn:aws:iam::{ACCOUNT_ID}:policy/cm-admin", "DefaultVersionId": "v2",
        "AttachmentCount": 1}]}, {"Scope": "Local", "OnlyAttached": True})
    iam.add_response("get_policy_version", {"PolicyVersion": {
        "Document": _doc(_allow("s3:GetObject"), _allow("iam:*", resource="*")),
        "VersionId": "v2", "IsDefaultVersion": True}},
        {"PolicyArn": f"arn:aws:iam::{ACCOUNT_ID}:policy/cm-admin", "VersionId": "v2"})
    with aws:
        findings = check_wildcard_policies(session=aws.session, region=aws.region)
    assert sorted(f.resource_id for f in findings) == ["app", "cm-admin"]
