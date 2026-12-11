"""Regression tests for lot 63 (3.13.1): minor issues left by the audits, fixed on request."""

from unittest.mock import patch

import pytest

from tests.test_regress_lot20_security_high import _managed
from tests.test_regress_lot25_iam import _snapshot, _user
from tests.test_regress_lot53_nat_security import _nat_001, _per_az, _regional

SELF = "arn:aws:iam::*:user/${aws:username}"


# --------------------------------------------------------------------------
# 1. MFA prompt with stdin closed: exit 3, not a traceback
# --------------------------------------------------------------------------

def test_mfa_prompt_with_closed_stdin_is_a_credentials_error():
    """`kosty audit <&-`: input() raised RuntimeError("lost sys.stdin"), a traceback."""
    from kosty.core.config import ConfigManager
    from kosty.core.exceptions import AuthenticationError
    manager = ConfigManager.__new__(ConfigManager)
    manager.profile = "p"
    manager.get = lambda key, default=None: "arn:aws:iam::123456789012:mfa/me" if key == "mfa_serial" else default
    with patch("builtins.input", side_effect=RuntimeError("input(): lost sys.stdin")), \
            pytest.raises(AuthenticationError):
        manager.read_mfa_token()


# --------------------------------------------------------------------------
# 2. A boundary's Deny on one's own user removes the own-user escalation
# --------------------------------------------------------------------------

def _escalations(identity, *boundary_statements):
    from kosty.providers.aws.error_utils import collect_contained_errors
    from kosty.providers.aws.services.iam.check_privilege_escalation import check_privilege_escalation
    boundary = _managed("b", *boundary_statements)
    user = _user("alice", *identity)
    user["PermissionsBoundary"] = {"PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": boundary["Arn"]}
    aws = _snapshot(users=[user], policies=[boundary])
    with aws:
        with collect_contained_errors("t", "us-east-1"):
            return [f.issue for f in check_privilege_escalation(session=aws.session, region=aws.region)]


def test_boundary_deny_on_own_user_removes_the_own_user_grant():
    allow = {"Effect": "Allow", "Action": ["iam:PutUserPolicy", "iam:AttachUserPolicy"], "Resource": SELF}
    issues = _escalations([allow], {"Effect": "Allow", "Action": "*", "Resource": "*"},
                          {"Effect": "Deny", "Action": ["iam:PutUserPolicy", "iam:AttachUserPolicy"],
                           "Resource": SELF})
    assert issues == []


def test_boundary_deny_on_own_user_keeps_a_grant_on_every_user():
    allow = {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": "*"}
    issues = _escalations([allow], {"Effect": "Allow", "Action": "*", "Resource": "*"},
                          {"Effect": "Deny", "Action": "iam:PutUserPolicy", "Resource": SELF})
    assert "User can escalate via PutUserPolicy" in issues


# --------------------------------------------------------------------------
# 3. RDS licence note: LicenseModel and RDS Custom
# --------------------------------------------------------------------------

@pytest.mark.parametrize("engine,model,noted", [
    ("sqlserver-se", "license-included", True),
    ("sqlserver-se", None, True),
    ("oracle-ee", "bring-your-own-license", False),
    ("custom-sqlserver-ee", None, True),
    ("custom-oracle-ee", None, True),   # its price differs from the MySQL baseline (lot 178)
    ("mysql", "general-public-license", False),
])
def test_engine_price_note_follows_the_licence_model(engine, model, noted):
    from kosty.providers.aws.services._pricing import engine_price_note
    assert bool(engine_price_note(engine, model)) is noted


# --------------------------------------------------------------------------
# 4. Mutation gaps: an "associating" AZ is billed; aws:userid stays strict
# --------------------------------------------------------------------------

def test_regional_nat_associating_az_is_billed():
    gateway = _regional()
    for address, status in zip(gateway["NatGatewayAddresses"], ("succeeded", "associating", "failed")):
        address["Status"] = status
    [finding] = _nat_001(gateway, _per_az(), [[], [], []])
    assert finding.monthly_savings == pytest.approx(65.70)


@pytest.mark.parametrize("value", ["AIDA*", "x", "111111111111:*", "1111111111112"])
def test_aws_userid_loose_values_do_not_pin(value):
    from tests.test_regress_lot59_security_cost import _public
    assert _public({"StringLike": {"aws:userid": value}})


def test_multi_profile_guide_explains_mfa():
    import os
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, "docs", "MULTI_PROFILE_GUIDE.md"), encoding="utf-8") as fh:
        assert "### Profiles with MFA" in fh.read()
