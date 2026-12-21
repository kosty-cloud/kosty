"""Regression tests: S3 ACL grants, WAF CloudFront scope, ACM key types, SSM patches.

Offline: every client is a botocore Stubber validated against the real API model.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest

from tests.aws_stubs import StubbedAWS

NOW = datetime.now(timezone.utc)
ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"
AUTH_USERS = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"


# --------------------------------------------------------------------------
# S3 ACLs
# --------------------------------------------------------------------------

def _s3_acl_run(check, uri, permission):
    aws = StubbedAWS()
    s3 = aws.stub("s3")
    s3.add_response("list_buckets", {"Buckets": [{"Name": "b1", "CreationDate": NOW}]})
    s3.add_client_error("get_public_access_block", "NoSuchPublicAccessBlockConfiguration",   # no bucket BPA
                        expected_params={"Bucket": "b1"})
    s3.add_response("get_bucket_acl", {"Owner": {"ID": "o"}, "Grants": [
        {"Grantee": {"Type": "Group", "URI": uri}, "Permission": permission}]}, {"Bucket": "b1"})
    s3.add_response("get_bucket_location", {"LocationConstraint": "eu-west-1"}, {"Bucket": "b1"})
    aws.no_account_public_access_block()
    with aws:
        return check(session=aws.session, region=aws.region)


@pytest.mark.parametrize("uri,permission", [
    (ALL_USERS, "FULL_CONTROL"), (AUTH_USERS, "READ"), (AUTH_USERS, "FULL_CONTROL")])
def test_s3_public_read_covers_full_control_and_authenticated_users(uri, permission):
    """Bug: FULL_CONTROL matched neither 'READ' nor 'WRITE', and AuthenticatedUsers
    (any AWS account) was ignored despite the docstring."""
    from kosty.providers.aws.services.s3.check_public_read import check_public_read
    findings = _s3_acl_run(check_public_read, uri, permission)
    assert [f.resource_id for f in findings] == ["b1"]
    assert findings[0].region == "eu-west-1"


@pytest.mark.parametrize("uri,permission", [(ALL_USERS, "FULL_CONTROL"), (AUTH_USERS, "WRITE")])
def test_s3_public_write_covers_full_control_and_authenticated_users(uri, permission):
    from kosty.providers.aws.services.s3.check_public_write import check_public_write
    findings = _s3_acl_run(check_public_write, uri, permission)
    assert [f.resource_id for f in findings] == ["b1"]


def test_s3_public_read_ignores_read_acp():
    from kosty.providers.aws.services.s3.check_public_read import check_public_read
    aws = StubbedAWS()
    s3 = aws.stub("s3")
    s3.add_response("list_buckets", {"Buckets": [{"Name": "b1", "CreationDate": NOW}]})
    s3.add_client_error("get_public_access_block", "NoSuchPublicAccessBlockConfiguration",   # no bucket BPA
                        expected_params={"Bucket": "b1"})
    s3.add_response("get_bucket_acl", {"Owner": {"ID": "o"}, "Grants": [
        {"Grantee": {"Type": "Group", "URI": ALL_USERS}, "Permission": "READ_ACP"}]}, {"Bucket": "b1"})
    aws.no_account_public_access_block()
    with aws:
        assert check_public_read(session=aws.session, region=aws.region) == []


# --------------------------------------------------------------------------
# WAF: CloudFront scope
# --------------------------------------------------------------------------

def _acl(name, scope="regional"):
    return {"Name": name, "Id": f"id-{name}", "Description": "acl", "LockToken": "t",
            "ARN": f"arn:aws:wafv2:us-east-1:123456789012:{scope}/webacl/{name}/id-{name}"}


def _web_acl(name, rules=(), scope="regional"):
    summary = _acl(name, scope)
    return {"WebACL": {"Name": name, "Id": summary["Id"], "ARN": summary["ARN"],
                       "DefaultAction": {"Allow": {}}, "Rules": list(rules),
                       "VisibilityConfig": {"SampledRequestsEnabled": True,
                                            "CloudWatchMetricsEnabled": True, "MetricName": "m"}},
            "LockToken": "t"}


def test_waf_checks_scan_cloudfront_acls_on_primary_region():
    """Bug: every WAF check used Scope='REGIONAL' only, so CloudFront Web ACLs
    (the most common deployment) were never audited."""
    from kosty.providers.aws.services.waf.check_no_rate_based_rule import check_no_rate_based_rule
    aws = StubbedAWS()
    waf = aws.stub("wafv2")
    waf.add_response("list_web_acls", {"WebACLs": []}, {"Scope": "REGIONAL"})
    waf.add_response("list_web_acls", {"WebACLs": [_acl("cf", "global")]}, {"Scope": "CLOUDFRONT"})
    waf.add_response("get_web_acl", _web_acl("cf", scope="global"),
                     {"Name": "cf", "Scope": "CLOUDFRONT", "Id": "id-cf"})
    with aws:
        findings = check_no_rate_based_rule(session=aws.session, region="us-east-1",
                                            primary_region="us-east-1")
    assert [(f.resource_id, f.region) for f in findings] == [("cf", "us-east-1")]


def test_waf_cloudfront_scope_scanned_once_not_per_region():
    from kosty.providers.aws.services.waf.check_no_bot_control import check_no_bot_control
    aws = StubbedAWS(region="eu-west-1")
    aws.stub("wafv2").add_response("list_web_acls", {"WebACLs": []}, {"Scope": "REGIONAL"})
    with aws:
        assert check_no_bot_control(session=aws.session, region="eu-west-1",
                                    primary_region="us-east-1") == []


def test_waf_list_web_acls_is_paginated():
    from kosty.providers.aws.services.waf.check_no_logging import check_no_logging
    aws = StubbedAWS(region="eu-west-1")
    waf = aws.stub("wafv2")
    waf.add_response("list_web_acls", {"WebACLs": [], "NextMarker": "m2"}, {"Scope": "REGIONAL"})
    waf.add_response("list_web_acls", {"WebACLs": [_acl("second")]},
                     {"Scope": "REGIONAL", "NextMarker": "m2"})
    waf.add_client_error("get_logging_configuration", "WAFNonexistentItemException",
                         expected_params={"ResourceArn": _acl("second")["ARN"]})
    from tests.test_regress_lot188_security import stub_no_managed_logging   # (lot 188)
    stub_no_managed_logging(waf, _acl("second")["ARN"])
    with aws:
        findings = check_no_logging(session=aws.session, region="eu-west-1", primary_region="us-east-1")
    assert [f.resource_id for f in findings] == ["second"]


def test_waf_acl_attached_to_appsync_is_associated():
    """Bug: only ALB and API Gateway associations were checked, so an ACL on
    AppSync/Cognito/App Runner/Verified Access was reported as unassociated."""
    from kosty.providers.aws.services.waf.check_unassociated_acls import check_unassociated_acls
    aws = StubbedAWS(region="eu-west-1")
    waf = aws.stub("wafv2")
    acl = _acl("api")
    waf.add_response("list_web_acls", {"WebACLs": [acl]}, {"Scope": "REGIONAL"})
    for resource_type, arns in (("APPLICATION_LOAD_BALANCER", []), ("API_GATEWAY", []),
                                ("APPSYNC", ["arn:aws:appsync:eu-west-1:123456789012:apis/x"])):
        waf.add_response("list_resources_for_web_acl", {"ResourceArns": arns},
                         {"WebACLArn": acl["ARN"], "ResourceType": resource_type})
    with aws:
        assert check_unassociated_acls(session=aws.session, region="eu-west-1",
                                       primary_region="us-east-1") == []


def test_waf_unreferenced_cloudfront_acl_is_unassociated():
    from kosty.providers.aws.services.waf.check_unassociated_acls import check_unassociated_acls
    aws = StubbedAWS()
    waf = aws.stub("wafv2")
    waf.add_response("list_web_acls", {"WebACLs": []}, {"Scope": "REGIONAL"})
    waf.add_response("list_web_acls", {"WebACLs": [_acl("cf", "global")]}, {"Scope": "CLOUDFRONT"})
    aws.stub("cloudfront").add_response("list_distributions", {"DistributionList": {
        "Marker": "", "MaxItems": 100, "IsTruncated": False, "Quantity": 0}})
    # no Amplify Hosting app uses it either, nor an Amplify Gen 3 app or a distribution tenant
    waf.add_response("list_resources_for_web_acl", {"ResourceArns": []},
                     {"WebACLArn": _acl("cf", "global")["ARN"], "ResourceType": "AMPLIFY"})
    from tests.test_regress_lot188_security import stub_no_cloudfront_users   # (lot 188)
    stub_no_cloudfront_users(waf, aws.stub("cloudfront"), _acl("cf", "global")["ARN"])
    with aws:
        findings = check_unassociated_acls(session=aws.session, region="us-east-1",
                                           primary_region="us-east-1")
    assert [f.resource_id for f in findings] == ["cf"]


def test_waf_cloudfront_acl_referenced_by_distribution_is_associated():
    from kosty.providers.aws.services.waf.check_unassociated_acls import _is_associated
    acl = _acl("cf", "global")
    session = MagicMock()
    paginator = session.client.return_value.get_paginator.return_value
    paginator.paginate.return_value = [{"DistributionList": {"Items": [{"WebACLId": acl["ARN"]}]}}]
    assert _is_associated(session, MagicMock(), "CLOUDFRONT", acl, {}) is True


# --------------------------------------------------------------------------
# ACM
# --------------------------------------------------------------------------

def test_acm_lists_every_key_type():
    """Bug: ListCertificates without Includes.keyTypes returns RSA_1024/RSA_2048
    only, so expiring ECDSA / RSA-4096 certificates were never reported."""
    from kosty.providers.aws.services.acm.check_expiring_certificates import (
        ALL_KEY_TYPES, check_expiring_certificates)
    from tests.test_regress_lot188_security import stub_acm_listings   # two listings (lot 188)
    assert len(ALL_KEY_TYPES) == 7   # every key type (stub_acm_listings sends them)
    aws = StubbedAWS()
    stub_acm_listings(aws.stub("acm"), [{
        "CertificateArn": "arn:aws:acm:us-east-1:123456789012:certificate/abc",
        "DomainName": "ec.example.com", "KeyAlgorithm": "EC-prime256v1",
        "NotAfter": NOW + timedelta(days=5, hours=1)}])
    with aws:
        findings = check_expiring_certificates(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["ec.example.com"]
    assert "5 days" in findings[0].issue
    assert findings[0].severity.value == "critical"


# --------------------------------------------------------------------------
# SSM
# --------------------------------------------------------------------------

def test_ssm_patch_states_are_queried_with_instance_ids():
    """Bug: describe_instance_patch_states was called without its required
    InstanceIds parameter, so it failed in every region and the check never
    reported anything."""
    from kosty.providers.aws.services.ssm.check_non_compliant_patches import check_non_compliant_patches
    aws = StubbedAWS()
    ssm = aws.stub("ssm")
    ssm.add_response("describe_instance_information",
                     {"InstanceInformationList": [{"InstanceId": "i-1"}, {"InstanceId": "i-2"}]}, {})
    ssm.add_response("describe_instance_patch_states", {"InstancePatchStates": [
        {"InstanceId": "i-1", "PatchGroup": "g", "BaselineId": "pb-0123456789abcdef0",
         "OperationStartTime": NOW, "OperationEndTime": NOW, "Operation": "Scan",
         "MissingCount": 3, "FailedCount": 0, "SecurityNonCompliantCount": 1},
        {"InstanceId": "i-2", "PatchGroup": "g", "BaselineId": "pb-0123456789abcdef0",
         "OperationStartTime": NOW, "OperationEndTime": NOW, "Operation": "Scan",
         "MissingCount": 0, "FailedCount": 0},
    ]}, {"InstanceIds": ["i-1", "i-2"]})
    with aws:
        findings = check_non_compliant_patches(session=aws.session, region=aws.region)
    assert [(f.resource_id, f.severity.value) for f in findings] == [("i-1", "critical")]


def test_ssm_batches_of_fifty():
    from kosty.providers.aws.services.ssm.check_non_compliant_patches import check_non_compliant_patches
    ids = [f"i-{n:03d}" for n in range(60)]
    aws = StubbedAWS()
    ssm = aws.stub("ssm")
    ssm.add_response("describe_instance_information",
                     {"InstanceInformationList": [{"InstanceId": i} for i in ids]}, {})
    ssm.add_response("describe_instance_patch_states", {"InstancePatchStates": []}, {"InstanceIds": ids[:50]})
    ssm.add_response("describe_instance_patch_states", {"InstancePatchStates": []}, {"InstanceIds": ids[50:]})
    with aws:
        assert check_non_compliant_patches(session=aws.session, region=aws.region) == []
