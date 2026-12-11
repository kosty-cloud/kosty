"""Regression tests for lot 73 (3.13.1, 18th audit): security and cost findings."""

import sys
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.test_regress_lot39_cost import _ec2
from tests.aws_stubs import strict_clients


# --------------------------------------------------------------------------
# 1. Public exposure S3: the rating does not depend on what could be read
# --------------------------------------------------------------------------

def _s3_rating(account_bpa, origin):
    from kosty.providers.aws.services.public_exposure import service as pe
    s3, s3control, cf = MagicMock(), MagicMock(), MagicMock()
    if account_bpa == "denied":
        s3control.get_public_access_block.side_effect = ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "x"}}, "GetPublicAccessBlock")
    else:
        s3control.get_public_access_block.side_effect = ClientError(
            {"Error": {"Code": "NoSuchPublicAccessBlockConfiguration", "Message": "x"}}, "GetPublicAccessBlock")
    s3.get_public_access_block.side_effect = ClientError(
        {"Error": {"Code": "NoSuchPublicAccessBlockConfiguration", "Message": "x"}}, "GetPublicAccessBlock")
    s3.get_bucket_acl.return_value = {"Grants": [
        {"Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"}, "Permission": "READ"}]}
    cf.get_paginator.return_value.paginate.return_value = [
        {"DistributionList": {"Items": [{"Origins": {"Items": [{"DomainName": origin}]}}] if origin else []}}]
    clients = {"s3": s3, "s3control": s3control, "cloudfront": cf}
    session = MagicMock()
    session.client.side_effect = strict_clients(clients)
    with patch.object(pe, "iter_items", return_value=iter([{"Name": "logs"}])), \
            patch.object(pe, "get_account_id", return_value="123456789012"), \
            patch.object(pe, "bucket_location", return_value={"LocationConstraint": "eu-west-1"}):
        with collect_contained_errors("t", "us-east-1"):
            [finding] = pe.PublicExposureService()._check_s3_public(session, "us-east-1")
    return finding


@pytest.mark.parametrize("account_bpa,origin", [
    ("denied", None), ("missing", None), ("denied", "logs.s3.eu-west-1.amazonaws.com"),
    ("missing", "logs.s3-fips.us-east-1.amazonaws.com"),
])
def test_s3_exposure_rating_is_stable(account_bpa, origin):
    """Bug (lot 69): an unreadable account Block Public Access made the list empty
    (CRITICAL), CloudFront still lowered the rating: the same public bucket was
    critical or high depending on the scan's permissions."""
    finding = _s3_rating(account_bpa, origin)
    # lot 175: the same rating either way, CRITICAL ("Account PublicAccessBlock ✗ / unknown" is
    # no protection; it was HIGH "Partially Protected")
    assert finding["severity"] == "critical"
    assert ("CloudFront" in finding["Details"]) is bool(origin)


# --------------------------------------------------------------------------
# 2. Public exposure load balancers: one failing listener lookup keeps the others
# --------------------------------------------------------------------------

@pytest.mark.parametrize("code", ["LoadBalancerNotFound", "Throttling"])
def test_one_failing_load_balancer_keeps_the_others(code):
    from kosty.providers.aws.services.public_exposure import service as pe
    elb = MagicMock()
    lbs = [{"LoadBalancerName": n, "LoadBalancerArn": f"arn:aws:elasticloadbalancing:us-east-1:1:loadbalancer/app/{n}/x",
            "Scheme": "internet-facing", "Type": "application"} for n in ("gone", "live")]
    elb.describe_listeners.side_effect = [ClientError({"Error": {"Code": code, "Message": "x"}}, "DescribeListeners"),
                                          {"Listeners": [{"Protocol": "HTTPS"}]}]
    session = MagicMock()
    session.client.return_value = elb
    with patch.object(pe, "iter_items", return_value=iter(lbs)), \
            patch.object(pe, "get_account_id", return_value="123456789012"), \
            patch.object(pe.PublicExposureService, "_get_waf_acl_resource_arns", return_value=set()):
        with collect_contained_errors("t", "us-east-1"):
            results = pe.PublicExposureService()._check_load_balancers(session, "us-east-1")
    # 3.13.1 (lot 87): a throttled one is listed with "HTTPS unknown"; a deleted one is gone
    assert [r["ResourceId"] for r in results] == (["live"] if code == "LoadBalancerNotFound" else ["gone", "live"])


# --------------------------------------------------------------------------
# 3. iam-009: data reads on every resource are sensitive
# --------------------------------------------------------------------------

@pytest.mark.parametrize("actions", [["dynamodb:Query", "dynamodb:Scan"], ["logs:FilterLogEvents"], ["es:ESHttpGet"],
                                     ["kinesis:GetRecords"], ["athena:GetQueryResults"], ["codecommit:GetFile"],
                                     ["ec2:GetLaunchTemplateData"]])
def test_data_reads_are_sensitive(actions):
    from kosty.providers.aws.services.iam.check_wildcard_policies import _wildcard_finding
    level, predicate = _wildcard_finding({"Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}]})
    assert level == "high" and "sensitive reads" in predicate


# --------------------------------------------------------------------------
# 4. Deny wildcard shapes: role*, role/?*, arn:aws*
# --------------------------------------------------------------------------

@pytest.mark.parametrize("resource", ["arn:aws:iam::*:role*", "arn:aws:iam::*:role/?*", "arn:aws*:iam::*:role/*"])
def test_deny_wildcard_shapes_are_subtracted(resource):
    from kosty.providers.aws.services.iam._permissions import _Permissions, _extract
    perms = _Permissions()
    _extract({"Statement": [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"},
                            {"Effect": "Deny", "Action": "iam:PassRole", "Resource": resource}]}, perms)
    assert not perms.allows("iam:PassRole")


# --------------------------------------------------------------------------
# 5. Cost: BYOL platforms have no licence note; old families' sizes
# --------------------------------------------------------------------------

@pytest.mark.parametrize("check", ["idle", "oversized"])
@pytest.mark.parametrize("platform", ["Red Hat BYOL Linux", "Windows BYOL"])
def test_byol_platform_has_no_licence_note(check, platform):
    [(_severity, _saving, risk)] = _ec2(check, "m5.xlarge", PlatformDetails=platform)
    assert "Linux price" not in risk


@pytest.mark.parametrize("instance_type,smallest,target", [
    ("c1.xlarge", False, "c1.medium"), ("c1.medium", True, None), ("t1.micro", True, None),
    ("m3.large", False, "m3.medium"), ("m1.large", False, "m1.medium"), ("m1.small", True, None),
])
def test_previous_generation_sizes(instance_type, smallest, target):
    from kosty.providers.aws.services._pricing import is_smallest_size, next_smaller_size
    assert is_smallest_size(instance_type) is smallest
    if target:
        assert next_smaller_size(instance_type) == target
