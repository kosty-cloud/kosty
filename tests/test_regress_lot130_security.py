"""Regression tests for lot 130 (3.13.1): audit 32 security findings —
lb-002 rules serving in clear behind a default redirect, Deny-unless coverage
with '?' against '*', --deep implicit denies kept."""

import pytest

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS

VPCE = {"StringNotEquals": {"aws:SourceVpce": "vpce-1"}}
ALB_ARN = f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT_ID}:loadbalancer/app/web/1"
LISTENER_ARN = f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT_ID}:listener/app/web/1/2"
REDIRECT = {"Type": "redirect", "RedirectConfig": {"Protocol": "HTTPS", "Port": "443", "StatusCode": "HTTP_301"}}


def _lb002(rules):
    from kosty.providers.aws.services.lb.check_load_balancers import check_http_without_redirect
    aws = StubbedAWS()
    elbv2 = aws.stub("elbv2")
    elbv2.add_response("describe_load_balancers", {"LoadBalancers": [{
        "LoadBalancerName": "web", "LoadBalancerArn": ALB_ARN, "Type": "application", "Scheme": "internet-facing"}]})
    elbv2.add_response("describe_listeners", {"Listeners": [{
        "ListenerArn": LISTENER_ARN, "Protocol": "HTTP", "Port": 80, "DefaultActions": [REDIRECT]}]},
        {"LoadBalancerArn": ALB_ARN})
    if rules is not None:
        elbv2.add_response("describe_rules", {"Rules": rules}, {"ListenerArn": LISTENER_ARN})
    else:
        elbv2.add_client_error("describe_rules", "Throttling", expected_params={"ListenerArn": LISTENER_ARN})
    aws.no_classic_load_balancers()
    with aws:
        return check_http_without_redirect(session=aws.session, region=aws.region)


def test_lb002_rule_forwarding_in_clear_behind_a_redirect():
    """Audit 32: lb-002 read DefaultActions only; a /api/* rule forwarding over
    HTTP served plaintext (public-exposure already said HTTPS ✗)."""
    rules = [{"IsDefault": True, "Actions": [REDIRECT]},
             {"IsDefault": False, "Conditions": [{"Field": "path-pattern", "Values": ["/api/*"]}],
              "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}]}]
    [finding] = _lb002(rules)
    assert finding.issue == "HTTP listener redirects to HTTPS but a rule serves content in clear"


@pytest.mark.parametrize("rules", [
    [{"IsDefault": True, "Actions": [REDIRECT]}],
    [{"IsDefault": True, "Actions": [REDIRECT]},
     {"IsDefault": False, "Actions": [{"Type": "fixed-response", "FixedResponseConfig": {"StatusCode": "404"}}]}],
])
def test_lb002_redirect_with_harmless_rules_is_fine(rules):
    assert _lb002(rules) == []


def test_lb002_unreadable_rules_keep_the_redirect_verdict():
    from kosty.providers.aws.error_utils import collect_contained_errors
    with collect_contained_errors("aws-lb-002", "us-east-1") as errors:
        assert _lb002(None) == []
    assert errors.messages


@pytest.mark.parametrize("allow,deny,public", [
    ("arn:aws:s3:::b/data*", "arn:aws:s3:::b/data?*", True),    # b/data itself is not denied
    ("arn:aws:s3:::b/data*", "arn:aws:s3:::b/data*", False),
    ("arn:aws:s3:::b/d?ta", "arn:aws:s3:::b/dxta", True),        # the filler is not the Deny's literal
    ("arn:aws:s3:::b/d?ta", "arn:aws:s3:::b/d?ta", False),
    ("arn:aws:s3:::b/data/x", "arn:aws:s3:::b/data/?", False),
    ("arn:aws:s3:::b/*", "arn:aws:s3:::b/*", False),
])
def test_deny_unless_question_mark_against_star(allow, deny, public):
    from kosty.providers.aws.policy_utils import public_statements
    doc = {"Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": allow},
        {"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": deny, "Condition": VPCE}]}
    assert bool(public_statements(doc)) is public


def test_deny_unless_question_mark_on_actions():
    from kosty.providers.aws.policy_utils import public_statements
    doc = {"Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject*", "Resource": "arn:aws:s3:::b/*"},
        {"Effect": "Deny", "Principal": "*", "Action": "s3:GetObject?*", "Resource": "arn:aws:s3:::b/*", "Condition": VPCE}]}
    assert public_statements(doc)   # s3:GetObject itself stays public


@pytest.mark.parametrize("action", ["bedrock:InvokeAgent", "bedrock:InvokeInlineAgent", "bedrock:RetrieveAndGenerate"])
def test_bedrock004_agents_and_knowledge_bases_are_ai_use(action):
    """Audit 32: a role that may only invoke Bedrock agents / knowledge bases uses AI."""
    from kosty.providers.aws.services.bedrock.check_shadow_ai import check_shadow_ai
    from tests.test_regress_lot20_security_high import _role
    from tests.test_regress_lot25_iam import _snapshot
    aws = _snapshot(roles=[dict(_role("agent-caller", {"Effect": "Allow", "Action": action, "Resource": "*"}), Tags=[])])
    with aws:
        findings = check_shadow_ai(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["agent-caller"]


# --------------------------------------------------------------------------
# Pre-merge review of lot 130
# --------------------------------------------------------------------------

@pytest.mark.parametrize("allow,deny,public", [
    ("arn:aws:s3:::b/a*aa*", "arn:aws:s3:::b/*aa?*", True),    # b/Xaa: first '*' long, second empty
    ("arn:aws:s3:::b/x*xx*", "arn:aws:s3:::b/*xx?*", True),
    ("arn:aws:s3:::b/aa*", "arn:aws:s3:::b/*a?", True),         # b/aaXXXX... is not denied
    ("arn:aws:s3:::b/a*b*", "arn:aws:s3:::b/a*", False),
])
def test_deny_unless_each_wildcard_expanded_independently(allow, deny, public):
    """Review: one expansion for every '*' missed mixed lengths."""
    from kosty.providers.aws.policy_utils import public_statements
    doc = {"Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": allow},
        {"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": deny, "Condition": VPCE}]}
    assert bool(public_statements(doc)) is public


def test_many_wildcards_are_not_decided():
    from kosty.providers.aws.policy_utils import _covered
    assert _covered(["arn:aws:s3:::b/" + "*a" * 8], ["*"], fold_case=False) is False   # conservative: public


def test_deny_writing_every_filler_does_not_crash():
    from kosty.providers.aws.policy_utils import _covered
    assert _covered(["x\x01\x02\x03\x04\x05\x06\x07*"], ["*\x01\x02\x03\x04\x05\x06\x07*"]) is False


@pytest.mark.parametrize("granted,denied,covered", [("9*9*", "*99?*", False), ("9*9*", "9*", True)])
def test_account_patterns_each_wildcard_expanded(granted, denied, covered):
    from kosty.providers.aws.services.iam._permissions import _account_pattern_covers
    assert _account_pattern_covers(denied, granted) is covered


def test_deep_explicit_deny_for_want_of_a_value_is_inconclusive():
    from tests.test_regress_lot113_security import _simulate
    confirmed, _ = _simulate([{"EvalActionName": "iam:PassRole", "EvalDecision": "explicitDeny",
                               "MissingContextValues": ["aws:SourceIp"]}])
    assert confirmed is None
