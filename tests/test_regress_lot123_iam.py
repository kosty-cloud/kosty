"""Regression tests for lot 123 (3.13.1): IAM wildcard matching with literal
brackets, NotResource forms that cover every resource, NotAction excluding
every real action."""

import pytest

from tests.test_regress_lot20_security_high import _role
from tests.test_regress_lot43_security import _iam_018

ADMIN = "Role has full administrator access (every escalation path)"


@pytest.mark.parametrize("action", ["iam:[P]utRolePolicy", "iam:Pu[t]*", "[i]am:*"])
def test_brackets_are_literal_in_actions(action):
    """IAM has no character classes: iam:[P]utRolePolicy names no action."""
    result = _iam_018(_role("r", {"Effect": "Allow", "Action": action, "Resource": "*"}))
    assert not any("PutRolePolicy" in r for r in result)


def test_wildcard_role_names_stay_broad():
    """Design: a role pattern with a wildcard is broad for roles (role/app-*),
    brackets included (over-reporting, the conservative side)."""
    result = _iam_018(_role("r", {"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": "arn:aws:iam::*:role/[a-z]*"}))
    assert any("PutRolePolicy" in r for r in result)


def test_plain_wildcards_still_match():
    assert any("PutRolePolicy" in r for r in _iam_018(_role("r", {"Effect": "Allow", "Action": "iam:Pu?RolePolicy",
                                                                  "Resource": "*"})))


@pytest.mark.parametrize("not_resource", ["**", "?*", "arn*", "arn:*"])
def test_notresource_covering_everything_allows_nothing(not_resource):
    """Allow * NotResource "**" (or "?*", "arn*") leaves no resource: it was ADMIN."""
    assert _iam_018(_role("r", {"Effect": "Allow", "Action": "*", "NotResource": not_resource})) != [ADMIN]


def test_notresource_on_one_service_is_unchanged():
    assert _iam_018(_role("r", {"Effect": "Allow", "Action": "*", "NotResource": "arn:aws:s3:::*"})) == [ADMIN]


@pytest.mark.parametrize("not_action", ["??*:*", "*:?*", "?*:*"])
def test_notaction_excluding_every_real_action_is_no_base(not_action):
    base = {"Effect": "Allow", "NotAction": not_action, "Resource": "*"}
    assert _iam_018(_role("r", base, {"Effect": "Allow", "Action": "iam:*", "Resource": "*"})) != [ADMIN]


def test_notaction_of_one_service_is_still_a_base():
    base = {"Effect": "Allow", "NotAction": "s3:*", "Resource": "*"}
    assert _iam_018(_role("r", base)) == [ADMIN]


def test_public_statement_deny_with_brackets_is_literal():
    """A "Deny unless from vpce" on s3:[G]etObject names no real action: the
    public grant stays (review: an unconditioned Deny was never subtracted)."""
    from kosty.providers.aws.policy_utils import public_statements
    policy = {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*"},
                            {"Effect": "Deny", "Principal": "*", "Action": "s3:[G]etObject", "Resource": "*",
                             "Condition": {"StringNotEquals": {"aws:SourceVpce": "vpce-1"}}}]}
    assert len(public_statements(policy)) == 1


# --------------------------------------------------------------------------
# Pre-merge review of lot 123
# --------------------------------------------------------------------------

@pytest.mark.parametrize("not_action", ["*s*", "*e*", "*:?????*", "s3:*", "*:get*"])
def test_notaction_with_a_literal_character_is_a_base(not_action):
    """Review: "*s*" matched the four sample actions but leaves iam:PutRolePolicy:
    with Allow iam:* it is an administrator (lot 123's samples lost it)."""
    base = {"Effect": "Allow", "NotAction": not_action, "Resource": "*"}
    assert _iam_018(_role("r", base, {"Effect": "Allow", "Action": "iam:*", "Resource": "*"})) == [ADMIN]


def test_iam_008_grants_everything_with_a_letter_notaction():
    from kosty.providers.aws.services.iam import _permissions
    perms = _permissions._Permissions()
    _permissions._extract({"Statement": [{"Effect": "Allow", "NotAction": "*s*", "Resource": "*"},
                                         {"Effect": "Allow", "Action": "iam:*", "Resource": "*"}]}, perms)
    assert _permissions.grants_everything(perms)


@pytest.mark.parametrize("action,sensitive", [("s3:[G]etObject", False), ("s3:GetObjec?", True)])
def test_iam_009_sensitive_reads_brackets_literal(action, sensitive):
    from kosty.providers.aws.services.iam.check_wildcard_policies import _wildcard_finding
    predicate = _wildcard_finding({"Statement": [{"Effect": "Allow", "Action": action, "Resource": "*"}]})[1]
    assert ("sensitive reads" in predicate) is sensitive


def test_role_paths_with_brackets_are_roles():
    """Review: the path samples had no '[': role paths may hold any printable ASCII."""
    result = _iam_018(_role("r", {"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": "arn:aws:iam::*:r*/[a]*"}))
    assert any("PutRolePolicy" in r for r in result)


@pytest.mark.parametrize("deny_account,kept", [("99?", True), ("9?*", False), ("99*", False), ("*", False)])
def test_assume_role_deny_on_an_account_pattern(deny_account, kept):
    """Review: a Deny on 99? (three characters: no account) does not cover a grant on 99*."""
    grant = {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "arn:aws:iam::99*:role/*"}
    deny = {"Effect": "Deny", "Action": "sts:AssumeRole", "Resource": f"arn:aws:iam::{deny_account}:role/*"}
    assert ("Role can escalate via AssumeRoleWildcard" in _iam_018(_role("r", grant, deny))) is kept


@pytest.mark.parametrize("not_resource,admin", [
    ("arn:aws-cn:*", True), ("arn:aws:s3*", True), ("arn:aws:s3*:*:*:*", True), ("arn:aws:lam*:*:*:*", True),
    ("arn:aws:i*", False), ("arn:aws:?am:*:*:*", False), ("arn:aws:*:*:*:*", False), ("arn:aws:?*:*:*:*", False)])
def test_notresource_on_some_services(not_resource, admin):
    """Bug (pre-existing): arn:aws:s3* (completed arn:aws:s3*:*:*:*) was read as
    every service: Allow * NotResource on it lost the administrator."""
    assert (_iam_018(_role("r", {"Effect": "Allow", "Action": "*", "NotResource": not_resource})) == [ADMIN]) is admin


@pytest.mark.parametrize("resource,admin", [
    ("arn:aws:s3*", True), ("arn:aws:s3*:*:*:*", True), ("arn:aws:lam*:*:*:*", True),
    ("arn:aws:i*:*:*:*", False), ("arn:aws:*:*:*:*", False)])
def test_deny_on_some_services(resource, admin):
    """Bug (pre-existing): a Deny on arn:aws:s3* denied every service: the
    administrator (and every IAM path) was hidden."""
    deny = {"Effect": "Deny", "Action": "*", "Resource": resource}
    assert (_iam_018(_role("r", {"Effect": "Allow", "Action": "*", "Resource": "*"}, deny)) == [ADMIN]) is admin


def test_one_iam_matcher():
    """Every IAM pattern match goes through _glob ('[' literal): no direct fnmatch call."""
    import inspect
    from kosty.providers.aws.services.iam import _permissions
    source = inspect.getsource(_permissions)
    assert source.count("fnmatch.fnmatchcase(") == 1
    for module in ("kosty.providers.aws.policy_utils", "kosty.providers.aws.services.iam.check_wildcard_policies",
                   "kosty.providers.aws.services.bedrock.check_shadow_ai"):
        import importlib
        text = inspect.getsource(importlib.import_module(module))
        assert text.count("fnmatch.fnmatchcase(") == text.count(".replace('[', '[[]')")


# --------------------------------------------------------------------------
# Pre-merge review of lot 123, round 2
# --------------------------------------------------------------------------

@pytest.mark.parametrize("granted,denied,covered", [
    ("9?*", "90*", False), ("9*?9", "9*0*9", False), ("1234?6789012", "123406789012", False),
    ("99*", "99?", False), ("999*", "99*", True), ("9?9*", "9*", True), ("999*", "*", True),
    ("9?9*", "9?9*", True), ("99*", "9?*", True), ("123456789012", "1234567890?2", True),
    ("99*", "99?*", False)])
def test_account_pattern_covers(granted, denied, covered):
    """Review round 2: '?' expanded to '0' let a Deny on 90* cover a grant on 9?* (91... stays)."""
    from kosty.providers.aws.services.iam._permissions import _account_pattern_covers
    assert _account_pattern_covers(denied, granted) is covered


def test_assume_role_9q_star_against_deny_90_star():
    grant = {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "arn:aws:iam::9?*:role/*"}
    deny = {"Effect": "Deny", "Action": "sts:AssumeRole", "Resource": "arn:aws:iam::90*:role/*"}
    assert "Role can escalate via AssumeRoleWildcard" in _iam_018(_role("r", grant, deny))


@pytest.mark.parametrize("service", ["iam", "?am", "*am", "i*m"])
def test_deny_on_own_account_iam_keeps_assume_role_elsewhere(service):
    """Review round 2: ?am / *am on the own account were not 'iam!' (own IAM only):
    AssumeRole into another account was hidden."""
    grant = {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "arn:aws:iam::999999999999:role/*"}
    deny = {"Effect": "Deny", "Action": "*", "Resource": f"arn:aws:{service}::123456789012:*"}
    assert "Role can escalate via AssumeRoleWildcard" in _iam_018(_role("r", grant, deny))


@pytest.mark.parametrize("resource", ["arn:aws:iam:::*", "arn:aws:?am:::*", "arn:aws:*:::*"])
def test_deny_on_account_less_arns_leaves_iam(resource):
    """Review round 2: IAM ARNs carry an account; ?am / * with an empty account match none."""
    deny = {"Effect": "Deny", "Action": "*", "Resource": resource}
    assert _iam_018(_role("r", {"Effect": "Allow", "Action": "*", "Resource": "*"}, deny)) == [ADMIN]


@pytest.mark.parametrize("field,admin", [("??", True), ("???*", False), ("*", False)])
def test_deny_on_a_wildcard_only_service_field(field, admin):
    deny = {"Effect": "Deny", "Action": "*", "Resource": f"arn:aws:{field}:*:*:*"}
    assert (_iam_018(_role("r", {"Effect": "Allow", "Action": "*", "Resource": "*"}, deny)) == [ADMIN]) is admin


def test_two_character_notaction_is_a_base():
    base = {"Effect": "Allow", "NotAction": "??:*", "Resource": "*"}
    assert _iam_018(_role("r", base, {"Effect": "Allow", "Action": "iam:*", "Resource": "*"})) == [ADMIN]


@pytest.mark.parametrize("action,ec2_kept", [("*", False), ("ec2:*", False), ("s3:*", True)])
def test_deny_on_account_less_arns_blocks_ec2_images(action, ec2_kept):
    """Legacy harness: arn:aws:*:*::* names EC2 images (no account), which
    RunInstances needs: a Deny on them blocks PassRole+EC2, not the IAM paths."""
    allow = {"Effect": "Allow", "Action": ["iam:PassRole", "ec2:*", "iam:PutUserPolicy", "sts:AssumeRole"], "Resource": "*"}
    result = _iam_018(_role("r", allow, {"Effect": "Deny", "Action": action, "Resource": "arn:aws:*:*::*"}))
    assert ("Role can escalate via PassRole+EC2" in result) is ec2_kept
    assert "Role can escalate via AssumeRoleWildcard" in result


@pytest.mark.parametrize("resource,ec2_kept", [
    ("arn:aws:*:*::image/ami-1", True), ("arn:aws:*:*::image/ami-1*", True), ("arn:aws:*:*::*1", True),
    ("arn:aws:*:::*", True),                      # empty region: images carry one
    ("arn:aws:*:*::image/*", False), ("arn:aws:*:*::?*", False), ("arn:aws:*:*::*", False)])
def test_account_less_deny_on_some_images_keeps_run_instances(resource, ec2_kept):
    """Review round 3: one sample image decided "every image": a Deny on
    image/ami-1 hid PassRole+EC2 (RunInstances stays open with other images)."""
    allow = {"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances"], "Resource": "*"}
    result = _iam_018(_role("r", allow, {"Effect": "Deny", "Action": "*", "Resource": resource}))
    assert ("Role can escalate via PassRole+EC2" in result) is ec2_kept


def test_account_less_deny_marks_s3_on_every_bucket_only():
    from kosty.providers.aws.services.iam import _permissions
    every = _permissions._denies_everywhere({"Effect": "Deny", "Action": "*", "Resource": "arn:aws:*:*::*"},
                                            "123456789012", None, "aws")
    some = _permissions._denies_everywhere({"Effect": "Deny", "Action": "*", "Resource": "arn:aws:*:*::b"},
                                           "123456789012", None, "aws")
    assert "s3" in every and "ec2/image" in every
    assert "s3" not in some and "ec2/image" not in some


@pytest.mark.parametrize("resource", ["arn:aws:*:*::" + "?" * 40 + "*", "arn:aws:*:*::???", "arn:aws:*:*::?"])
def test_account_less_deny_on_long_or_bounded_names_keeps_run_instances(resource):
    """Review round 4: 40 '?' (or no '*') do not cover every image."""
    allow = {"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances"], "Resource": "*"}
    result = _iam_018(_role("r", allow, {"Effect": "Deny", "Action": "*", "Resource": resource}))
    assert "Role can escalate via PassRole+EC2" in result


@pytest.mark.parametrize("name,kept", [("????????*", True), ("?" * 40 + "*", True), ("?????*", False), ("?*", False)])
def test_deny_on_long_wildcard_iam_names(name, kept):
    """Review round 4 (pre-existing): ????????* was read as every IAM resource;
    role/abc (8 characters) stays open."""
    allow = {"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": "*"}
    deny = {"Effect": "Deny", "Action": "iam:PutRolePolicy", "Resource": f"arn:aws:iam::*:{name}"}
    assert ("Role can escalate via PutRolePolicy" in _iam_018(_role("r", allow, deny))) is kept
