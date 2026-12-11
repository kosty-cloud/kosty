"""Regression tests for lot 126 (3.13.1): Denies compare resources
case-sensitively; public-exposure lists internet-facing Classic LBs."""

import pytest

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS

VPCE = {"StringNotEquals": {"aws:SourceVpce": "vpce-1a2b3c4d"}}
NO_SG = "SG unknown (no security group on the Classic LB: the targets' groups decide)"   # a CLB listed without SecurityGroups (lot 176)


@pytest.mark.parametrize("allow_resource,deny_resource,public", [
    ("arn:aws:s3:::b/Public/*", "arn:aws:s3:::b/public/*", True),    # S3 keys are case-sensitive
    ("arn:aws:s3:::b/public/*", "arn:aws:s3:::b/public/*", False),
    ("arn:aws:s3:::b/public/x", "arn:aws:s3:::b/*", False),
    ("arn:aws:sqs:us-east-1:1:Queue", "arn:aws:sqs:us-east-1:1:queue", True),
])
def test_deny_unless_compares_resources_case_sensitively(allow_resource, deny_resource, public):
    from kosty.providers.aws.policy_utils import public_statements
    doc = {"Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": allow_resource},
        {"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": deny_resource, "Condition": VPCE}]}
    assert bool(public_statements(doc)) is public


def test_deny_unless_actions_stay_case_insensitive():
    from kosty.providers.aws.policy_utils import public_statements
    doc = {"Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "S3:GetObject", "Resource": "arn:aws:s3:::b/*"},
        {"Effect": "Deny", "Principal": "*", "Action": "s3:getobject", "Resource": "arn:aws:s3:::b/*", "Condition": VPCE}]}
    assert public_statements(doc) == []


def _clb(name, scheme, *protocols):
    def listener(p):
        protocol, _, port = p.partition(":")
        return {"Listener": {"Protocol": protocol, "LoadBalancerPort": int(port or 1), "InstancePort": 80}}
    return {"LoadBalancerName": name, "Scheme": scheme, "DNSName": f"{name}.elb.amazonaws.com",
            "ListenerDescriptions": [listener(p) for p in protocols]}


def _exposure(clbs):
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    aws = StubbedAWS()
    aws.stub("elbv2").add_response("describe_load_balancers", {"LoadBalancers": []})
    aws.stub("wafv2").add_response("list_web_acls", {"WebACLs": []}, {"Scope": "REGIONAL"})
    aws.stub("elb").add_response("describe_load_balancers", {"LoadBalancerDescriptions": clbs})
    with aws:
        return PublicExposureService()._check_load_balancers(aws.session, aws.region)


def test_internet_facing_classic_lbs_are_listed():
    """Audit 31: an internet-facing CLB never appeared in the attack-surface map."""
    result = _exposure([_clb("web", "internet-facing", "HTTP"), _clb("api", "internet-facing", "HTTPS"),
                        _clb("mixed", "internet-facing", "HTTPS", "HTTP"), _clb("inner", "internal", "HTTP")])
    by_name = {r["ResourceName"]: r for r in result}
    assert set(by_name) == {"web", "api", "mixed"}
    # lot 176: a security-group entry follows (none here: unknown); HTTPS is shown, not rated
    assert by_name["web"]["Protections"][0] == "HTTPS ✗" and by_name["mixed"]["Protections"][0] == "HTTPS ✗"
    assert by_name["api"]["Protections"] == ["HTTPS ✓", NO_SG] and by_name["api"]["ExposureLevel"] == "Exposed & Unprotected"
    assert by_name["web"]["ResourceType"] == "Classic LB"
    assert by_name["web"]["Details"]["ARN"] == \
        f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT_ID}:loadbalancer/web"


def test_classic_lb_failure_keeps_the_alb_results():
    from kosty.providers.aws.error_utils import collect_contained_errors
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    aws = StubbedAWS()
    alb = {"LoadBalancerName": "alb", "LoadBalancerArn": f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT_ID}:loadbalancer/app/alb/1",
           "Scheme": "internet-facing", "Type": "application", "DNSName": "x"}
    elbv2 = aws.stub("elbv2")
    elbv2.add_response("describe_load_balancers", {"LoadBalancers": [alb]})
    elbv2.add_response("describe_listeners", {"Listeners": [{"Protocol": "HTTPS", "Port": 443}]},
                       {"LoadBalancerArn": alb["LoadBalancerArn"]})
    aws.stub("wafv2").add_response("list_web_acls", {"WebACLs": []}, {"Scope": "REGIONAL"})
    aws.stub("elb").add_client_error("describe_load_balancers", "AccessDenied")
    with aws:
        with collect_contained_errors("aws-exposure-001", aws.region) as errors:
            result = PublicExposureService()._check_load_balancers(aws.session, aws.region)
    assert [r["ResourceName"] for r in result] == ["alb"] and errors.messages


@pytest.mark.parametrize("protocols,expected", [
    (("TCP:22",), "HTTPS ✗"), ((), "HTTPS ✗"), (("SSL:443",), "HTTPS ✓"),
    (("TCP:443",), "HTTPS unknown (TCP 443: TLS may end at the targets)"),
    (("HTTPS:443", "TCP:80"), "HTTPS ✓"), (("TCP:443", "HTTP:80"), "HTTPS ✗")])
def test_classic_lb_listener_protocols(protocols, expected):
    """Review: TCP-only, SSL and no listener; TCP 443 as for an NLB."""
    [finding] = _exposure([_clb("x", "internet-facing", *protocols)])
    assert finding["Protections"] == [expected, NO_SG]   # NO_SG: lot 176


def test_classic_lbs_listed_when_elbv2_is_denied():
    from kosty.providers.aws.error_utils import collect_contained_errors
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    aws = StubbedAWS()
    aws.stub("elbv2").add_client_error("describe_load_balancers", "AccessDenied")
    aws.stub("wafv2").add_response("list_web_acls", {"WebACLs": []}, {"Scope": "REGIONAL"})
    aws.stub("elb").add_response("describe_load_balancers",
                                 {"LoadBalancerDescriptions": [_clb("web", "internet-facing", "HTTP:80")]})
    aws.allow_unstubbed_calls("ListWebACLs")   # the ALB section stops before reading WAF
    with aws:
        with collect_contained_errors("aws-exposure-001", aws.region):
            result = PublicExposureService()._check_load_balancers(aws.session, aws.region)
    assert [r["ResourceName"] for r in result] == ["web"]
