"""Regression tests for lot 121 (3.13.1): Classic Load Balancers in lb-002
(HTTP listeners), lb-004 (deprecated TLS policies) and lb-005 (access logs)."""

import pytest

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS
from kosty.providers.aws.error_utils import collect_contained_errors

ARN = f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT_ID}:loadbalancer/legacy"


def _clb(listeners):
    return {"LoadBalancerName": "legacy", "ListenerDescriptions": [
        {"Listener": {"Protocol": protocol, "LoadBalancerPort": port, "InstanceProtocol": "HTTP", "InstancePort": 80},
         "PolicyNames": policies} for protocol, port, policies in listeners]}


def _run(check, clbs, setup_classic=None, alb=None):
    aws = StubbedAWS()
    elbv2 = aws.stub("elbv2")
    elbv2.add_response("describe_load_balancers", {"LoadBalancers": alb or []})
    classic = aws.stub("elb")
    classic.add_response("describe_load_balancers", {"LoadBalancerDescriptions": clbs})
    if setup_classic:
        setup_classic(classic)
    with aws:
        with collect_contained_errors(check.__name__, aws.region) as errors:
            findings = check(session=aws.session, region=aws.region)
    assert errors.messages == []
    return [(f.resource_id, f.issue, f.arn) for f in findings]


def test_lb002_http_listener_on_a_classic_load_balancer():
    from kosty.providers.aws.services.lb.check_load_balancers import check_http_without_redirect
    assert _run(check_http_without_redirect, [_clb([("HTTP", 80, [])])]) == [
        ("legacy", "HTTP listener on a Classic Load Balancer (it cannot redirect to HTTPS)", ARN)]


def test_lb002_https_only_classic_load_balancer():
    from kosty.providers.aws.services.lb.check_load_balancers import check_http_without_redirect
    assert _run(check_http_without_redirect, [_clb([("HTTPS", 443, []), ("TCP", 22, [])])]) == []


def _policies(attributes):
    def setup(classic):
        classic.add_response("describe_load_balancer_policies", {"PolicyDescriptions": [{
            "PolicyName": "my-ssl", "PolicyTypeName": "SSLNegotiationPolicyType",
            "PolicyAttributeDescriptions": [{"AttributeName": k, "AttributeValue": v} for k, v in attributes]}]},
            {"LoadBalancerName": "legacy", "PolicyNames": ["my-ssl"]})
    return setup


@pytest.mark.parametrize("attributes,issue", [
    ([("Reference-Security-Policy", "ELBSecurityPolicy-2016-08"), ("Protocol-TLSv1", "true")],
     "Deprecated TLS policy on a Classic Load Balancer: ELBSecurityPolicy-2016-08"),
    ([("Protocol-TLSv1.1", "true"), ("Protocol-TLSv1.2", "true")], "Deprecated TLS policy on a Classic Load Balancer: my-ssl"),
    ([("Protocol-SSLv3", "true")], "Deprecated TLS policy on a Classic Load Balancer: my-ssl"),
])
def test_lb004_classic_deprecated_tls(attributes, issue):
    from kosty.providers.aws.services.lb.check_lb_advanced import check_deprecated_tls
    assert _run(check_deprecated_tls, [_clb([("HTTPS", 443, ["my-ssl"])])], _policies(attributes)) == [
        ("legacy", issue, ARN)]


def test_lb004_classic_tls12_only():
    from kosty.providers.aws.services.lb.check_lb_advanced import check_deprecated_tls
    attributes = [("Reference-Security-Policy", "ELBSecurityPolicy-TLS-1-2-2017-01"), ("Protocol-TLSv1", "false"),
                  ("Protocol-TLSv1.1", "false"), ("Protocol-TLSv1.2", "true")]
    assert _run(check_deprecated_tls, [_clb([("SSL", 443, ["my-ssl"])])], _policies(attributes)) == []


def test_lb004_classic_without_tls_listener_reads_no_policy():
    from kosty.providers.aws.services.lb.check_lb_advanced import check_deprecated_tls
    assert _run(check_deprecated_tls, [_clb([("HTTP", 80, ["AWSConsole-LBCookieStickinessPolicy"])])]) == []


@pytest.mark.parametrize("enabled,reported", [(False, True), (True, False)])
def test_lb005_classic_access_logs(enabled, reported):
    from kosty.providers.aws.services.lb.check_lb_advanced import check_no_access_logs

    def setup(classic):
        classic.add_response("describe_load_balancer_attributes",
                             {"LoadBalancerAttributes": {"AccessLog": {"Enabled": enabled}}},
                             {"LoadBalancerName": "legacy"})
    result = _run(check_no_access_logs, [_clb([("HTTP", 80, [])])], setup)
    assert result == ([("legacy", "Access logs not enabled (Classic Load Balancer)", ARN)] if reported else [])


def test_clb_listing_error_keeps_the_alb_findings():
    from kosty.providers.aws.services.lb.check_load_balancers import check_http_without_redirect
    alb_arn = f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT_ID}:loadbalancer/app/web/abc"
    aws = StubbedAWS()
    elbv2 = aws.stub("elbv2")
    elbv2.add_response("describe_load_balancers", {"LoadBalancers": [
        {"LoadBalancerArn": alb_arn, "LoadBalancerName": "web", "Type": "application"}]})
    elbv2.add_response("describe_listeners", {"Listeners": [{"Protocol": "HTTP", "Port": 80, "DefaultActions": [
        {"Type": "forward"}]}]}, {"LoadBalancerArn": alb_arn})
    aws.stub("elb").add_client_error("describe_load_balancers", "AccessDenied")
    with aws:
        with collect_contained_errors("aws-lb-002", aws.region) as errors:
            findings = check_http_without_redirect(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["web"] and errors.messages


# --------------------------------------------------------------------------
# Pre-merge review of lot 121
# --------------------------------------------------------------------------

def _two_part(check, classic_setup, clbs):
    """The ALB part fails (AccessDenied): the CLB part still runs."""
    aws = StubbedAWS()
    aws.stub("elbv2").add_client_error("describe_load_balancers", "AccessDenied")
    classic = aws.stub("elb")
    classic.add_response("describe_load_balancers", {"LoadBalancerDescriptions": clbs})
    if classic_setup:
        classic_setup(classic)
    with aws:
        with collect_contained_errors(check.__name__, aws.region) as errors:
            findings = check(session=aws.session, region=aws.region)
    return findings, errors.messages


def test_alb_failure_does_not_hide_clb_findings():
    from kosty.providers.aws.services.lb.check_lb_advanced import check_deprecated_tls, check_no_access_logs
    from kosty.providers.aws.services.lb.check_load_balancers import check_http_without_redirect
    findings, errors = _two_part(check_http_without_redirect, None, [_clb([("HTTP", 80, [])])])
    assert [f.resource_id for f in findings] == ["legacy"] and errors
    findings, errors = _two_part(check_deprecated_tls, _policies([("Protocol-TLSv1", "true")]),
                                 [_clb([("HTTPS", 443, ["my-ssl"])])])
    assert [f.resource_id for f in findings] == ["legacy"] and errors

    def logs(classic):
        classic.add_response("describe_load_balancer_attributes",
                             {"LoadBalancerAttributes": {"AccessLog": {"Enabled": False}}}, {"LoadBalancerName": "legacy"})
    findings, errors = _two_part(check_no_access_logs, logs, [_clb([("HTTP", 80, [])])])
    assert [f.resource_id for f in findings] == ["legacy"] and errors


def _second(name):
    clb = _clb([("HTTPS", 443, ["my-ssl"])])
    clb["LoadBalancerName"] = name
    return clb


def test_one_failing_clb_does_not_stop_the_next():
    from kosty.providers.aws.services.lb.check_lb_advanced import check_deprecated_tls, check_no_access_logs
    aws = StubbedAWS()
    aws.stub("elbv2").add_response("describe_load_balancers", {"LoadBalancers": []})
    classic = aws.stub("elb")
    classic.add_response("describe_load_balancers", {"LoadBalancerDescriptions": [_second("a"), _second("b")]})
    classic.add_client_error("describe_load_balancer_policies", "AccessDenied",
                             expected_params={"LoadBalancerName": "a", "PolicyNames": ["my-ssl"]})
    classic.add_response("describe_load_balancer_policies", {"PolicyDescriptions": [{
        "PolicyName": "my-ssl", "PolicyAttributeDescriptions": [{"AttributeName": "Protocol-TLSv1", "AttributeValue": "true"}]}]},
        {"LoadBalancerName": "b", "PolicyNames": ["my-ssl"]})
    with aws:
        with collect_contained_errors("aws-lb-004", aws.region):
            assert [f.resource_id for f in check_deprecated_tls(session=aws.session, region=aws.region)] == ["b"]
    aws = StubbedAWS()
    aws.stub("elbv2").add_response("describe_load_balancers", {"LoadBalancers": []})
    classic = aws.stub("elb")
    classic.add_response("describe_load_balancers", {"LoadBalancerDescriptions": [_second("a"), _second("b")]})
    classic.add_client_error("describe_load_balancer_attributes", "AccessDenied", expected_params={"LoadBalancerName": "a"})
    classic.add_response("describe_load_balancer_attributes", {"LoadBalancerAttributes": {"AccessLog": {"Enabled": False}}},
                         {"LoadBalancerName": "b"})
    with aws:
        with collect_contained_errors("aws-lb-005", aws.region):
            assert [f.resource_id for f in check_no_access_logs(session=aws.session, region=aws.region)] == ["b"]


@pytest.mark.parametrize("attributes,policy_name", [
    ([("Reference-Security-Policy", "ELBSecurityPolicy-2016-08")], "my-ssl"),     # reference only
    ([("Protocol-TLSv1", "true")], "my-ssl"),                                      # TLS 1.0 only
    ([], "ELBSecurityPolicy-2015-03"),                                             # predefined name, not expanded
])
def test_lb004_policy_signals(attributes, policy_name):
    from kosty.providers.aws.services.lb.check_lb_advanced import check_deprecated_tls

    def setup(classic):
        classic.add_response("describe_load_balancer_policies", {"PolicyDescriptions": [{
            "PolicyName": policy_name,
            "PolicyAttributeDescriptions": [{"AttributeName": k, "AttributeValue": v} for k, v in attributes]}]},
            {"LoadBalancerName": "legacy", "PolicyNames": [policy_name]})
    result = _run(check_deprecated_tls, [_clb([("HTTPS", 443, [policy_name])])], setup)
    assert [r[0] for r in result] == ["legacy"]


def test_lb004_stickiness_then_ssl_policy():
    from kosty.providers.aws.services.lb.check_lb_advanced import check_deprecated_tls

    def setup(classic):
        classic.add_response("describe_load_balancer_policies", {"PolicyDescriptions": [
            {"PolicyName": "sticky", "PolicyAttributeDescriptions": [{"AttributeName": "CookieExpirationPeriod",
                                                                      "AttributeValue": "60"}]},
            {"PolicyName": "my-ssl", "PolicyAttributeDescriptions": [{"AttributeName": "Protocol-TLSv1.1",
                                                                      "AttributeValue": "true"}]}]},
            {"LoadBalancerName": "legacy", "PolicyNames": ["my-ssl", "sticky"]})
    result = _run(check_deprecated_tls, [_clb([("HTTPS", 443, ["sticky", "my-ssl"])])], setup)
    assert [r[1] for r in result] == ["Deprecated TLS policy on a Classic Load Balancer: my-ssl"]


def test_clb_severities_and_partition():
    from kosty.providers.aws.services.lb.check_lb_advanced import check_no_access_logs
    from kosty.providers.aws.services.lb.check_load_balancers import check_http_without_redirect
    aws = StubbedAWS(region="us-gov-west-1")
    aws.stub("elbv2").add_response("describe_load_balancers", {"LoadBalancers": []})
    aws.stub("elb").add_response("describe_load_balancers", {"LoadBalancerDescriptions": [_clb([("HTTP", 80, [])])]})
    with aws:
        [finding] = check_http_without_redirect(session=aws.session, region=aws.region)
    assert finding.severity.value == "high"
    assert finding.arn == f"arn:aws-us-gov:elasticloadbalancing:us-gov-west-1:{ACCOUNT_ID}:loadbalancer/legacy"

    def logs(classic):
        classic.add_response("describe_load_balancer_attributes",
                             {"LoadBalancerAttributes": {"AccessLog": {"Enabled": False}}}, {"LoadBalancerName": "legacy"})
    aws = StubbedAWS()
    aws.stub("elbv2").add_response("describe_load_balancers", {"LoadBalancers": []})
    classic = aws.stub("elb")
    classic.add_response("describe_load_balancers", {"LoadBalancerDescriptions": [_clb([("HTTP", 80, [])])]})
    logs(classic)
    with aws:
        [finding] = check_no_access_logs(session=aws.session, region=aws.region)
    assert finding.severity.value == "medium"


def test_lb004_classic_severity():
    from kosty.providers.aws.services.lb.check_lb_advanced import check_deprecated_tls
    aws = StubbedAWS()
    aws.stub("elbv2").add_response("describe_load_balancers", {"LoadBalancers": []})
    classic = aws.stub("elb")
    classic.add_response("describe_load_balancers", {"LoadBalancerDescriptions": [_clb([("HTTPS", 443, ["my-ssl"])])]})
    _policies([("Protocol-TLSv1", "true")])(classic)
    with aws:
        [finding] = check_deprecated_tls(session=aws.session, region=aws.region)
    assert finding.severity.value == "high"


# --------------------------------------------------------------------------
# Pre-merge review of lot 121, round 2
# --------------------------------------------------------------------------

@pytest.mark.parametrize("policy_name,attributes", [
    ("Disable-TLS-1-0-Policy", [("Protocol-SSLv3", "false"), ("Protocol-TLSv1", "false"),
                                ("Protocol-TLSv1.1", "false"), ("Protocol-TLSv1.2", "true")]),
    ("Migrated-from-TLS-1-1", [("Reference-Security-Policy", "ELBSecurityPolicy-TLS-1-2-2017-01")]),
])
def test_policy_attributes_win_over_its_name(policy_name, attributes):
    from kosty.providers.aws.services.lb.check_lb_advanced import check_deprecated_tls

    def setup(classic):
        classic.add_response("describe_load_balancer_policies", {"PolicyDescriptions": [{
            "PolicyName": policy_name,
            "PolicyAttributeDescriptions": [{"AttributeName": k, "AttributeValue": v} for k, v in attributes]}]},
            {"LoadBalancerName": "legacy", "PolicyNames": [policy_name]})
    assert _run(check_deprecated_tls, [_clb([("HTTPS", 443, [policy_name])])], setup) == []


@pytest.mark.parametrize("name", ["ELBSecurityPolicy-2015-03", "ELBSecurityPolicy-2015-02", "ELBSecurityPolicy-2014-10",
                                  "ELBSecurityPolicy-2014-01", "ELBSecurityPolicy-2011-08",
                                  "ELBSample-ELBDefaultCipherPolicy", "ELBSample-OpenSSLDefaultCipherPolicy"])
def test_predefined_classic_policies_accept_tls10(name):
    from kosty.providers.aws.services.lb.check_lb_advanced import accepts_deprecated_tls
    assert accepts_deprecated_tls(name)


@pytest.mark.parametrize("name", ["ELBSecurityPolicy-TLS-1-2-2017-01", "my-ELBSample-copy", "custom"])
def test_other_policy_names_are_not_deprecated(name):
    from kosty.providers.aws.services.lb.check_lb_advanced import accepts_deprecated_tls
    assert not accepts_deprecated_tls(name)


def test_stubbed_aws_fails_on_an_unstubbed_service():
    """The guard (lot 121): a check asking for a service the test did not stub
    fails the test (the KeyError was contained and the test passed)."""
    from kosty.providers.aws.services.lb.check_load_balancers import check_http_without_redirect
    aws = StubbedAWS()
    aws.stub("elbv2").add_response("describe_load_balancers", {"LoadBalancers": []})
    with pytest.raises(AssertionError, match="unstubbed AWS service"):
        with aws:
            check_http_without_redirect(session=aws.session, region=aws.region)


def test_stubbed_aws_allow_unstubbed_opt_out():
    from kosty.providers.aws.services.lb.check_load_balancers import check_http_without_redirect
    aws = StubbedAWS().allow_unstubbed("elb")
    aws.stub("elbv2").add_response("describe_load_balancers", {"LoadBalancers": []})
    with aws:
        assert check_http_without_redirect(session=aws.session, region=aws.region) == []
