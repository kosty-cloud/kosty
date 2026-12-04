"""Regression tests for lot 122 (3.13.1): test guards and waf-001 on an
unreadable Amplify association."""

from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS, strict_clients
from tests.test_regress_lot117_tests import ACL_ARN, _cloudfront_session


@pytest.mark.parametrize("code,reported", [("InternalFailure", []), ("WAFInvalidParameterException", ["edge"])])
def test_waf_001_cloudfront_amplify_error(code, reported):
    """Bug: an unexpected error listing the ACL's Amplify apps was swallowed and
    the ACL reported unassociated; now unknown (not reported on a guess), as
    for the regional types. A resource type the API does not offer stays 'none'."""
    from kosty.providers.aws.error_utils import collect_contained_errors
    from kosty.providers.aws.services.waf import check_unassociated_acls as mod
    session, _ = _cloudfront_session([{"Id": "E1", "WebACLId": ""}])
    waf = MagicMock()
    waf.list_resources_for_web_acl.side_effect = ClientError({"Error": {"Code": code, "Message": "x"}},
                                                             "ListResourcesForWebACL")
    acl = {"Name": "edge", "Id": "1111", "ARN": ACL_ARN}
    with patch.object(mod, "iter_web_acls", return_value=iter([(waf, "CLOUDFRONT", acl, "us-east-1")])), \
            patch.object(mod, "get_account_id", return_value=ACCOUNT_ID):
        with collect_contained_errors("aws-waf-001", "us-east-1"):
            findings = mod.check_unassociated_acls(session=session, region="us-east-1")
    assert [f.resource_id for f in findings] == reported


def test_stubbed_aws_fails_on_an_unstubbed_operation():
    """The guard (lot 122): a call the botocore Stubber refused (no queued
    response) fails the test, although the check contained the error."""
    from kosty.providers.aws.services.lb.check_load_balancers import check_http_without_redirect
    aws = StubbedAWS()
    aws.stub("elbv2")   # describe_load_balancers not queued
    aws.no_classic_load_balancers()
    with pytest.raises(AssertionError, match="did not stub"):
        with aws:
            check_http_without_redirect(session=aws.session, region=aws.region)


def test_strict_clients_records_a_missing_service():
    from tests import aws_stubs
    lookup = strict_clients({"s3": object()})
    with pytest.raises(KeyError):
        lookup("ec2", region_name="us-east-1")
    assert aws_stubs._MISSING_SERVICES[-1:] == ["ec2"]
    aws_stubs._MISSING_SERVICES.pop()   # recorded on purpose: not this test's failure
    with pytest.raises(KeyError):
        strict_clients({}, allow=["ec2"])("ec2")
    assert "ec2" not in aws_stubs._MISSING_SERVICES
    assert lookup("s3") is not None


# --------------------------------------------------------------------------
# Pre-merge review of lot 122
# --------------------------------------------------------------------------

def test_conftest_guard_is_active(request):
    """The autouse fixture runs for every test and checks after it."""
    import inspect
    from tests import conftest
    assert "_fail_on_silent_aws_gaps" in request.fixturenames
    source = inspect.getsource(conftest._fail_on_silent_aws_gaps.__wrapped__)
    body = source.split("yield", 1)
    assert "reset_guard()" in body[0] and "assert_no_silent_aws_gaps()" in body[1]


def test_conftest_guard_fails_on_a_missing_service():
    from tests import aws_stubs
    aws_stubs._MISSING_SERVICES.append("ec2")
    try:
        with pytest.raises(AssertionError, match="ec2"):
            aws_stubs.assert_no_silent_aws_gaps()
    finally:
        aws_stubs.reset_guard()
    aws_stubs.assert_no_silent_aws_gaps()   # reset: nothing left


def test_conftest_guard_fails_on_an_unowned_refusal():
    from tests import aws_stubs
    client, stub = aws_stubs.stubbed_client("s3")
    try:
        with stub, pytest.raises(Exception):
            client.list_buckets()               # nothing queued: refused
        assert len(stub.refused) == 1           # recorded once
        with pytest.raises(AssertionError, match="ListBuckets"):
            aws_stubs.assert_no_silent_aws_gaps()
    finally:
        aws_stubs.reset_guard()


def test_stubbed_aws_checks_its_sts_stub():
    from tests.aws_stubs import StubbedAWS
    aws = StubbedAWS()
    with pytest.raises(AssertionError, match="GetCallerIdentity"):
        with aws:
            sts = aws.session.client("sts")
            for _ in range(6):                  # five identities are queued
                try:
                    sts.get_caller_identity()
                except Exception:
                    pass


def test_stubbed_aws_clears_the_credential_keyed_caches():
    """Review: the caches keyed by str(credentials) are emptied per StubbedAWS
    (a reused MagicMock id served the previous block's answer)."""
    from kosty.providers.aws.services.bedrock import _usage
    from kosty.providers.aws.services.iam import _authz
    from tests.aws_stubs import StubbedAWS
    _usage._CACHE[("k", "us-east-1", "bedrock")] = True
    _authz._CACHE["k"] = (0.0, object())
    _authz._AWS_MANAGED["arn:aws:iam::aws:policy/X"] = (0.0, {})
    with StubbedAWS():
        assert not _usage._CACHE and not _authz._CACHE
        assert "arn:aws:iam::aws:policy/X" in _authz._AWS_MANAGED   # shared on purpose
    _authz._AWS_MANAGED.pop("arn:aws:iam::aws:policy/X", None)


def test_stubbed_aws_fails_on_a_parameter_mismatch():
    from tests.aws_stubs import StubbedAWS
    aws = StubbedAWS()
    aws.stub("s3").add_response("get_bucket_policy", {"Policy": "{}"}, {"Bucket": "expected"})
    with pytest.raises(AssertionError, match="GetBucketPolicy"):
        with aws:
            s3 = aws.session.client("s3")
            try:
                s3.get_bucket_policy(Bucket="other")      # refused: wrong parameters
            except Exception:
                pass
            s3.get_bucket_policy(Bucket="expected")       # the queue is empty again
