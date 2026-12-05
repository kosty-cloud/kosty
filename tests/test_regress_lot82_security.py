"""Regression tests for lot 82 (3.13.1, 21st audit): security findings."""

from unittest.mock import MagicMock, patch

import pytest

from tests.test_regress_lot20_security_high import _role
from tests.test_regress_lot43_security import _iam_018

OTHER = "999999999999"


# --------------------------------------------------------------------------
# 1. Every IAM resource type stays within its type (lot 76 regression)
# --------------------------------------------------------------------------

@pytest.mark.parametrize("kind", ["oidc-provider", "saml-provider", "mfa", "server-certificate"])
def test_other_iam_types_are_not_all_of_iam(kind):
    """Bug (lot 76): iam:* on oidc-provider/* was every IAM action: 13 CRITICAL paths."""
    statement = {"Effect": "Allow", "Action": "iam:*", "Resource": f"arn:aws:iam::*:{kind}/*"}
    assert _iam_018(_role("r", statement)) == []


@pytest.mark.parametrize("name,kind", [("oidc-provider/*", "oidc-provider"), ("role/app-*", "role"),
                                       ("role*", "role"), ("ro?e/*", None), ("*", None), ("r*", None)])
def test_iam_kind(name, kind):
    from kosty.providers.aws.services.iam._permissions import _iam_kind
    assert _iam_kind(name) == kind


# --------------------------------------------------------------------------
# 2. Another account's resources that cannot be roles grant no AssumeRole
# --------------------------------------------------------------------------

@pytest.mark.parametrize("name,expected", [("u*", False), ("oidc-provider/*", False), ("r*", True),
                                           ("*/*", True), ("ro?e/*", True), ("role/app-*", True)])
def test_other_account_assume_role_only_on_roles(name, expected):
    statement = {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": f"arn:aws:iam::{OTHER}:{name}"}
    assert ("Role can escalate via AssumeRoleWildcard" in _iam_018(_role("r", statement))) is expected


# --------------------------------------------------------------------------
# 3. Deny NotResource [own user, other roles] keeps AssumeRole
# --------------------------------------------------------------------------

def test_deny_not_resource_own_user_and_roles_keeps_assume_role():
    from kosty.providers.aws.services.iam._permissions import _applies, _denies_everywhere
    stmt = {"Effect": "Deny", "Action": "*",
            "NotResource": ["arn:aws:iam::123456789012:user/${aws:username}", f"arn:aws:iam::{OTHER}:role/*"]}
    denied = _denies_everywhere(stmt, "123456789012", "/", "aws")
    assert denied == {"-iam/user-self", "-assume-role"}   # lot 87: marker renamed
    assert not _applies("sts:AssumeRole", denied) and _applies("s3:GetObject", denied)


# --------------------------------------------------------------------------
# 4. iam-009: bare-name services; sub-types; launch templates
# --------------------------------------------------------------------------

@pytest.mark.parametrize("action,resource,level", [
    ("sqs:SendMessage", "arn:aws:sqs:us-east-1:123456789012:user*", None),
    ("sns:Publish", "arn:aws:sns:us-east-1:123456789012:image*", None),
    ("dynamodb:GetRecords", "arn:aws:dynamodb:*:*:table/*/stream/*", "high"),
    ("dynamodb:GetItem", "arn:aws:dynamodb:*:*:table/*/index/*", "high"),
    ("ec2:GetLaunchTemplateData", "arn:aws:ec2:*:*:launch-template*", "high"),
])
def test_iam_009_types(action, resource, level):
    from kosty.providers.aws.services.iam.check_wildcard_policies import _wildcard_finding
    assert _wildcard_finding({"Statement": [{"Effect": "Allow", "Action": action, "Resource": resource}]})[0] == level


# --------------------------------------------------------------------------
# 5. Load balancer listeners
# --------------------------------------------------------------------------

def _lb(lb_type, listeners, rules=None):
    from kosty.providers.aws.error_utils import collect_contained_errors
    from kosty.providers.aws.services.public_exposure import service as pe
    elb = MagicMock()
    elb.describe_listeners.return_value = {"Listeners": listeners}
    elb.describe_rules.return_value = {"Rules": rules or []}
    session = MagicMock()
    session.client.return_value = elb
    lb = {"LoadBalancerName": "a", "LoadBalancerArn": "arn:aws:elasticloadbalancing:us-east-1:1:loadbalancer/x/a/x",
          "Scheme": "internet-facing", "Type": lb_type}
    with patch.object(pe, "iter_items", return_value=iter([lb])), \
            patch.object(pe, "get_account_id", return_value="123456789012"), \
            patch.object(pe.PublicExposureService, "_get_waf_acl_resource_arns", return_value=set()):
        with collect_contained_errors("t", "us-east-1"):
            [finding] = pe.PublicExposureService()._check_load_balancers(session, "us-east-1")
    return finding["Issue"]


_REDIRECT = [{"Type": "redirect", "RedirectConfig": {"Protocol": "HTTPS"}}]


@pytest.mark.parametrize("lb_type,listeners,rules,expected", [
    ("network", [{"Protocol": "TLS", "Port": 443}, {"Protocol": "TCP", "Port": 22}], None, "HTTPS ✓"),
    ("network", [{"Protocol": "TCP", "Port": 443}], None, "HTTPS unknown"),
    ("application", [{"Protocol": "HTTPS"}, {"Protocol": "HTTP", "ListenerArn": "l",
                                             "DefaultActions": [{"Type": "fixed-response"}]}], None, "HTTPS ✓"),
    ("application", [{"Protocol": "HTTPS"}, {"Protocol": "HTTP", "ListenerArn": "l", "DefaultActions": _REDIRECT}],
     [{"Actions": [{"Type": "forward"}]}], "HTTPS ✗"),
    ("application", [{"Protocol": "HTTPS"}, {"Protocol": "HTTP", "ListenerArn": "l", "DefaultActions": _REDIRECT}],
     [{"Actions": _REDIRECT, "IsDefault": True}], "HTTPS ✓"),
])
def test_listeners(lb_type, listeners, rules, expected):
    """Bug (lot 80): a fixed response or an NLB SSH listener was "HTTPS ✗";
    a forwarding rule behind a redirecting default action was "HTTPS ✓"."""
    assert expected in _lb(lb_type, listeners, rules)


# --------------------------------------------------------------------------
# 6. An unreachable non-primary region is reported (not passed silently)
# --------------------------------------------------------------------------

def test_unreachable_non_primary_region_fails():
    """Bug (lot 81): CloudFront / ECR Public, skipped outside the primary region,
    counted as answering sections: an unreachable eu-west-1 passed silently.

    Lot 136 (maintainer's decision): the check no longer raises for one
    unreachable region (a partial outage exits 0 with warnings, as for every other
    check). Still holds: eu-west-1 does not pass silently: its sections are
    recorded as "AWS could not answer" warnings, and when the primary region did
    not answer either, the scan exits 5 (the engine's rule, lot 132)."""
    from botocore.exceptions import EndpointConnectionError
    from kosty.core.engine import ScanEngine
    from kosty.core.exit_codes import exit_code_for_errors, is_unreachable_error
    from kosty.core.models import CheckMetadata, FindingType
    from kosty.providers.aws.error_utils import CONTAINED_SUFFIX, handle_check_error
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    unreachable = EndpointConnectionError(endpoint_url="https://x")
    down = set()

    def section(name):
        def run(self, session, region, *a, **k):
            # CloudFront / ECR Public (global) only run on the primary region
            if region in down and (name not in ("_check_cloudfront", "_check_ecr_public") or region == "us-east-1"):
                handle_check_error(unreachable)
            return []
        return run
    names = [n for n in dir(PublicExposureService) if n.startswith("_check_")]

    def check(session, region, **kwargs):
        return PublicExposureService().audit(MagicMock(), region, primary_region="us-east-1")
    entry = {"func": check, "metadata": CheckMetadata(check_id="aws-exposure-001", service="PublicExposure",
                                                      provider="aws", finding_type=FindingType.SECURITY)}
    tasks = [(entry, "us-east-1"), (entry, "eu-west-1")]
    with patch.multiple(PublicExposureService, **{n: section(n) for n in names}):
        down.add("eu-west-1")
        _findings, errors = ScanEngine(max_workers=1)._run_tasks(tasks, object())
        assert errors and all("[eu-west-1]" in e and e.endswith(CONTAINED_SUFFIX) and is_unreachable_error(e)
                              for e in errors)
        assert exit_code_for_errors(errors) == 0   # a partial outage
        down.add("us-east-1")
        _findings, errors = ScanEngine(max_workers=1)._run_tasks(tasks, object())
        assert exit_code_for_errors(errors) == 5   # AWS answered nothing
