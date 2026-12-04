"""Regression tests for lot 115 (3.13.1, 30th audit): public exposure with
unreadable settings, lambda-002 S3 principal, rds-013 SQL Server, bedrock-010
conditions, acm-001 expired certificates in use."""

import json
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS

DENIED = ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "Op")


# --------------------------------------------------------------------------
# Public exposure: an unreadable setting is unknown, the resource is kept
# --------------------------------------------------------------------------

def _apigw(stages=None, resources=None):
    from kosty.providers.aws.services.public_exposure import service as mod
    apigw = MagicMock()
    apigw.get_stages.side_effect = stages if isinstance(stages, Exception) else None
    if not isinstance(stages, Exception):
        apigw.get_stages.return_value = {"item": stages or []}

    def items(client, op, key, **kw):
        if op == "get_rest_apis":
            return iter([{"id": "a1", "name": "shop"}])
        if isinstance(resources, Exception):
            raise resources
        return iter(resources or [])
    session = MagicMock()
    session.client.return_value = apigw
    svc = mod.PublicExposureService()
    with patch.object(mod, "iter_items", side_effect=items), \
            patch.object(svc, "_get_account_id", return_value=ACCOUNT_ID), \
            patch.object(svc, "_get_waf_acl_resource_arns", return_value=set()):
        with collect_contained_errors("exposure", "us-east-1") as errors:
            results = svc._check_apigateway(session, "us-east-1")
    return results, errors.messages


def test_api_with_unreadable_methods_is_auth_unknown():
    """Bug: get_resources denied gave "Protected / Auth ✓"."""
    [result], errors = _apigw(stages=[{"stageName": "prod", "webAclArn": "x"}], resources=DENIED)
    text = json.dumps(result)
    assert "Auth unknown" in text and "Auth \\u2713" not in text and "Auth ✓" not in text
    assert errors


def test_api_with_unreadable_stages_is_kept():
    """Bug: get_stages denied dropped the API from the report."""
    [result], errors = _apigw(stages=DENIED, resources=[])
    assert "stages unreadable" in json.dumps(result) and errors


@pytest.mark.parametrize("resources,expected", [
    ([{"path": "/", "resourceMethods": {"GET": {"authorizationType": "NONE"}}}], "Auth \\u2717"),
    ([{"path": "/", "resourceMethods": {"GET": {"authorizationType": "AWS_IAM"}}}], "Auth \\u2713"),
])
def test_api_auth_when_readable(resources, expected):
    [result], _ = _apigw(stages=[{"stageName": "prod"}], resources=resources)
    assert expected in json.dumps(result)


def test_public_policy_bucket_with_unreadable_acl_is_reported():
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    aws = StubbedAWS()
    aws.stub("s3control").add_client_error("get_public_access_block", "NoSuchPublicAccessBlockConfiguration",
                                           expected_params={"AccountId": ACCOUNT_ID})
    s3 = aws.stub("s3")
    s3.add_response("list_buckets", {"Buckets": [{"Name": "b"}]})
    s3.add_client_error("get_public_access_block", "NoSuchPublicAccessBlockConfiguration",
                        expected_params={"Bucket": "b"})
    s3.add_client_error("get_bucket_acl", "AccessDenied", expected_params={"Bucket": "b"})
    s3.add_response("get_bucket_policy", {"Policy": json.dumps({"Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}]})},
        {"Bucket": "b"})
    aws.stub("cloudfront").add_response("list_distributions", {"DistributionList": {
        "Marker": "", "MaxItems": 100, "IsTruncated": False, "Quantity": 0}})
    s3.add_response("get_bucket_location", {"LocationConstraint": "eu-west-1"}, {"Bucket": "b"})
    with aws:
        with collect_contained_errors("exposure", "us-east-1"):
            results = PublicExposureService()._check_s3_public(aws.session, aws.region)
    assert results


# --------------------------------------------------------------------------
# lambda-002: S3 service principal without aws:SourceAccount (Lambda.1)
# --------------------------------------------------------------------------

def _lambda(statement):
    from kosty.providers.aws.services.lambda_func import check_functions as mod
    policy = json.dumps({"Statement": [statement]})
    lam = MagicMock()
    lam.get_paginator.return_value.paginate.return_value = [{"Functions": [
        {"FunctionName": "fn", "FunctionArn": "arn:aws:lambda:us-east-1:1:function:fn"}]}]
    lam.get_policy.return_value = {"Policy": policy}
    session = MagicMock()
    session.client.return_value = lam
    with patch.object(mod, "iter_items", side_effect=lambda *a, **k: iter([])), \
            patch.object(mod, "get_account_id", return_value="1"):
        with collect_contained_errors("aws-lambda-002", "us-east-1"):
            lam_findings = mod.check_public_functions(session=session, region="us-east-1")
    return [f.issue for f in lam_findings]


S3_INVOKE = {"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"}, "Action": "lambda:InvokeFunction",
             "Resource": "arn:aws:lambda:us-east-1:1:function:fn",
             "Condition": {"ArnLike": {"AWS:SourceArn": "arn:aws:s3:::uploads"}}}


def test_s3_principal_without_source_account():
    assert _lambda(S3_INVOKE) == ["S3 may invoke it without aws:SourceAccount"]


@pytest.mark.parametrize("key", ["aws:SourceAccount", "AWS:SourceOwner"])
def test_s3_principal_pinned_to_the_account(key):
    statement = json.loads(json.dumps(S3_INVOKE))
    statement["Condition"]["StringEquals"] = {key: "1"}
    assert _lambda(statement) == []


def test_other_service_principals_unchanged():
    statement = dict(S3_INVOKE, Principal={"Service": "events.amazonaws.com"})
    assert _lambda(statement) == []


def test_public_policy_reported_once():
    statement = dict(S3_INVOKE, Principal="*", Condition={})
    assert _lambda(statement) == ["Publicly accessible function"]


# --------------------------------------------------------------------------
# rds-013 SQL Server; bedrock-010 pinned Principal *; acm-001 expired in use
# --------------------------------------------------------------------------

@pytest.mark.parametrize("engine,version,flagged", [
    ("sqlserver-se", "13.00.6435.1.v1", True), ("sqlserver-ee", "14.00.3460.9.v1", False),
    ("sqlserver-web", "15.00.4365.2.v1", False), ("sqlserver-ex", "12.00.6449.1.v1", True),
])
def test_rds013_sql_server(engine, version, flagged):
    from tests.test_regress_lot90_cost import _db, _run
    findings = _run("check_outdated_engine", "check_outdated_engine", [_db("d", engine, EngineVersion=version)])
    assert bool(findings) is flagged


@pytest.mark.parametrize("condition,expected", [
    ({"StringEquals": {"aws:PrincipalAccount": "999999999999"}}, ["999999999999"]),
    ({"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::888888888888:role/*"}}, ["888888888888"]),
    ({"StringEquals": {"aws:PrincipalAccount": ACCOUNT_ID}}, []),
    ({"StringNotEquals": {"aws:PrincipalAccount": "999999999999"}}, []),
])
def test_bedrock010_star_pinned_to_accounts(condition, expected):
    from kosty.providers.aws.services.bedrock.check_cross_account_model_access import _external_accounts
    stmt = {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Condition": condition}
    assert _external_accounts(stmt, ACCOUNT_ID) == expected


def test_bedrock010_named_accounts_unchanged():
    from kosty.providers.aws.services.bedrock.check_cross_account_model_access import _external_accounts
    stmt = {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::777777777777:root"}, "Action": "s3:GetObject"}
    assert _external_accounts(stmt, ACCOUNT_ID) == ["777777777777"]


def _acm(certificates):
    from kosty.providers.aws.services.acm import check_expiring_certificates as mod
    acm = MagicMock()
    acm.get_paginator.return_value.paginate.return_value = [{"CertificateSummaryList": certificates}]
    session = MagicMock()
    session.client.return_value = acm
    with patch.object(mod, "get_account_id", return_value=ACCOUNT_ID):
        with collect_contained_errors("aws-acm-001", "us-east-1"):
            findings = mod.check_expiring_certificates(session=session, region="us-east-1")
    kwargs = acm.get_paginator.return_value.paginate.call_args.kwargs
    return [(f.issue, f.severity.value) for f in findings], kwargs


def _cert(days, **extra):
    return dict({"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/c", "DomainName": "example.com",
                 "NotAfter": datetime.now(timezone.utc) + timedelta(days=days, hours=12)}, **extra)


def test_acm_expired_and_in_use():
    """Bug: only ISSUED certificates were listed: an expired one still attached was missed."""
    findings, kwargs = _acm([_cert(-3, Status="EXPIRED", InUse=True)])
    assert findings == [("Certificate expired 3 day(s) ago and is still in use", "critical")]
    assert kwargs["CertificateStatuses"] == ["ISSUED", "EXPIRED"]


def test_acm_expired_and_unused_is_ignored():
    assert _acm([_cert(-30, Status="EXPIRED", InUse=False)])[0] == []


def test_acm_issued_unchanged():
    assert _acm([_cert(10, Status="ISSUED")])[0] == [("Certificate expires in 10 days", "high")]


# --------------------------------------------------------------------------
# Pre-merge review of lot 115
# --------------------------------------------------------------------------

@pytest.mark.parametrize("condition", [
    {"StringNotEquals": {"aws:SourceAccount": "1"}}, {"Null": {"aws:SourceAccount": "false"}},
    {"StringLike": {"aws:SourceAccount": "*"}}, {"StringEquals": {"aws:SourceAccount": "${aws:PrincipalAccount}"}},
])
def test_s3_source_account_that_pins_nothing(condition):
    """Review: the constraint is read, not the key's name."""
    statement = dict(S3_INVOKE, Condition=dict(S3_INVOKE["Condition"], **condition))
    assert _lambda(statement) == ["S3 may invoke it without aws:SourceAccount"]


def test_s3_source_account_if_exists_pins():
    statement = dict(S3_INVOKE, Condition={"StringEqualsIfExists": {"aws:SourceAccount": "123456789012"}})
    assert _lambda(statement) == []


def test_s3_principal_upper_case_and_single_statement():
    from kosty.providers.aws.services.lambda_func.check_functions import _s3_without_source_account
    statement = dict(S3_INVOKE, Principal={"Service": ["S3.AMAZONAWS.COM"]})
    assert _s3_without_source_account({"Statement": statement})


def test_s3_deny_and_malformed_condition_blocks():
    from kosty.providers.aws.services.lambda_func.check_functions import _s3_without_source_account
    assert not _s3_without_source_account({"Statement": [dict(S3_INVOKE, Effect="Deny")]})
    assert _s3_without_source_account({"Statement": [dict(S3_INVOKE, Condition={"StringEquals": "x"})]})


def test_public_s3_policy_reported_once():
    statement = dict(S3_INVOKE, Principal={"Service": "s3.amazonaws.com", "AWS": "*"}, Condition={})
    assert _lambda(statement) == ["Publicly accessible function"]


@pytest.mark.parametrize("engine", ["sqlserver-ee", "sqlserver-se", "sqlserver-ex", "sqlserver-web"])
def test_rds013_every_sql_server_edition_2016_is_outdated(engine):
    from tests.test_regress_lot90_cost import _db, _run
    assert _run("check_outdated_engine", "check_outdated_engine", [_db("d", engine, EngineVersion="13.00.6435.1.v1")])


@pytest.mark.parametrize("principal", [{"AWS": "*"}, {"AWS": ["*"]}])
def test_bedrock010_aws_star_forms(principal):
    from kosty.providers.aws.services.bedrock.check_cross_account_model_access import _external_accounts
    stmt = {"Effect": "Allow", "Principal": principal, "Action": "s3:GetObject",
            "Condition": {"StringEquals": {"aws:PrincipalAccount": ["999999999999", "999999999999"]}}}
    assert _external_accounts(stmt, ACCOUNT_ID) == ["999999999999"]


def test_acm_expired_hours_ago():
    findings, _ = _acm([_cert(-1, Status="EXPIRED", InUse=True)])
    assert findings == [("Certificate expired 1 day(s) ago and is still in use", "critical")]


def test_acm_issued_past_not_after_not_in_use():
    findings, _ = _acm([_cert(-2, Status="ISSUED", InUse=False)])
    assert findings == [("Certificate expired 2 day(s) ago", "critical")]


# --------------------------------------------------------------------------
# Pre-merge review of lot 115, round 2
# --------------------------------------------------------------------------

def test_malformed_s3_condition_does_not_hide_the_public_finding():
    from kosty.providers.aws.services.lambda_func import check_functions as mod
    policy = json.dumps({"Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "lambda:InvokeFunction", "Resource": "*"},
        {"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"}, "Action": "lambda:InvokeFunction",
         "Condition": "x"}]})
    lam = MagicMock()
    lam.get_paginator.return_value.paginate.return_value = [{"Functions": [
        {"FunctionName": "fn", "FunctionArn": "arn:aws:lambda:us-east-1:1:function:fn"}]}]
    lam.get_policy.return_value = {"Policy": policy}
    session = MagicMock()
    session.client.return_value = lam
    with patch.object(mod, "iter_items", side_effect=lambda *a, **k: iter([])), \
            patch.object(mod, "get_account_id", return_value="1"):
        with collect_contained_errors("aws-lambda-002", "us-east-1") as errors:
            findings = mod.check_public_functions(session=session, region="us-east-1")
    assert [f.issue for f in findings] == ["Publicly accessible function"] and errors.messages == []


def test_blocks_are_anded_after_if_exists_stripping():
    statement = dict(S3_INVOKE, Condition={"StringLike": {"aws:SourceAccount": "123456789012"},
                                           "StringLikeIfExists": {"aws:SourceAccount": "*"}})
    assert _lambda(statement) == []


def test_lower_case_if_exists_operator():
    statement = dict(S3_INVOKE, Condition={"stringequalsifexists": {"aws:SourceAccount": "123456789012"}})
    assert _lambda(statement) == []


def test_s3_statement_without_condition():
    statement = {k: v for k, v in S3_INVOKE.items() if k != "Condition"}
    assert _lambda(statement) == ["S3 may invoke it without aws:SourceAccount"]
