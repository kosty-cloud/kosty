"""Lot 220 (3.15, theme 1): CloudFront distribution security.

New global service `cloudfront` with five read-only checks:

* aws-cloudfront-001 — no WAF web ACL (MEDIUM). FSBP CloudFront.6.
* aws-cloudfront-002 — viewer protocol policy allows plaintext HTTP (MEDIUM). FSBP CloudFront.3.
* aws-cloudfront-003 — viewer minimum TLS below 1.2 on a custom cert (MEDIUM). Default
  *.cloudfront.net certs skipped. Not mapped.
* aws-cloudfront-004 — access logging disabled (MEDIUM). FSBP CloudFront.5.
* aws-cloudfront-005 — S3 REST origin without OAC/OAI (HIGH). FSBP CloudFront.13.

AccessDenied must surface (re-raised by handle_check_error), never a silent clean result.

Offline: the CloudFront DistributionSummary shape has many required members, so these
behaviour tests drive the checks with a MagicMock client (the repo's established pattern
for CloudFront, e.g. the waf-001 tests). Full-shape fidelity is covered by the contract test.
"""

import importlib
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

from kosty.core.models import Severity, FindingType

_ACCT = "123456789012"


def _run(module, func, items, config=None, raise_list=None, raise_config=None):
    mod = importlib.import_module(f"kosty.providers.aws.services.cloudfront.{module}")
    cf = MagicMock()
    if raise_list is not None:
        cf.list_distributions.side_effect = ClientError(
            {"Error": {"Code": raise_list, "Message": "x"}}, "ListDistributions")
    else:
        cf.list_distributions.return_value = {"DistributionList": {"Items": items}}
    if raise_config is not None:
        cf.get_distribution_config.side_effect = ClientError(
            {"Error": {"Code": raise_config, "Message": "x"}}, "GetDistributionConfig")
    elif config is not None:
        cf.get_distribution_config.return_value = {"DistributionConfig": config}
    session = MagicMock()
    session.client.return_value = cf
    with patch.object(mod, "get_account_id", return_value=_ACCT):
        return getattr(mod, func)(session=session, region="global")


# -- 001 WAF ----------------------------------------------------------------

def test_001_waf_present_is_clean():
    assert _run("check_waf", "check_no_waf",
                [{"Id": "E1", "WebACLId": "arn:aws:wafv2:...:global/webacl/x/1"}]) == []


def test_001_no_waf_is_flagged():
    findings = _run("check_waf", "check_no_waf", [{"Id": "E1", "WebACLId": ""}])
    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "aws-cloudfront-001" and f.service == "CloudFront"
    assert f.severity == Severity.MEDIUM and f.region == "global"


def test_001_missing_webacl_key_is_flagged():
    assert len(_run("check_waf", "check_no_waf", [{"Id": "E1"}])) == 1


# -- 002 encryption in transit ----------------------------------------------

def test_002_redirect_to_https_is_clean():
    assert _run("check_encryption_in_transit", "check_http_allowed",
                [{"Id": "E1", "DefaultCacheBehavior": {"ViewerProtocolPolicy": "redirect-to-https"}}]) == []


def test_002_allow_all_default_is_flagged():
    findings = _run("check_encryption_in_transit", "check_http_allowed",
                    [{"Id": "E1", "DefaultCacheBehavior": {"ViewerProtocolPolicy": "allow-all"}}])
    assert len(findings) == 1 and findings[0].severity == Severity.MEDIUM


def test_002_allow_all_in_extra_behavior_is_flagged():
    findings = _run("check_encryption_in_transit", "check_http_allowed",
                    [{"Id": "E1", "DefaultCacheBehavior": {"ViewerProtocolPolicy": "https-only"},
                      "CacheBehaviors": {"Items": [{"ViewerProtocolPolicy": "allow-all"}]}}])
    assert len(findings) == 1


# -- 003 minimum TLS --------------------------------------------------------

def test_003_default_certificate_is_skipped():
    # Default *.cloudfront.net cert: minimum protocol fixed by AWS, not actionable.
    assert _run("check_min_tls", "check_weak_min_tls",
                [{"Id": "E1", "ViewerCertificate": {"CloudFrontDefaultCertificate": True,
                                                    "MinimumProtocolVersion": "TLSv1"}}]) == []


def test_003_custom_cert_weak_tls_is_flagged():
    findings = _run("check_min_tls", "check_weak_min_tls",
                    [{"Id": "E1", "ViewerCertificate": {"CloudFrontDefaultCertificate": False,
                                                        "ACMCertificateArn": "arn:...",
                                                        "MinimumProtocolVersion": "TLSv1.1_2016"}}])
    assert len(findings) == 1 and findings[0].severity == Severity.MEDIUM


def test_003_custom_cert_strong_tls_is_clean():
    assert _run("check_min_tls", "check_weak_min_tls",
                [{"Id": "E1", "ViewerCertificate": {"CloudFrontDefaultCertificate": False,
                                                    "ACMCertificateArn": "arn:...",
                                                    "MinimumProtocolVersion": "TLSv1.2_2021"}}]) == []


# -- 004 logging ------------------------------------------------------------

def test_004_logging_enabled_is_clean():
    assert _run("check_logging", "check_no_logging", [{"Id": "E1"}],
                config={"Logging": {"Enabled": True, "Bucket": "b", "Prefix": ""}}) == []


def test_004_logging_disabled_is_flagged():
    findings = _run("check_logging", "check_no_logging", [{"Id": "E1"}],
                    config={"Logging": {"Enabled": False}})
    assert len(findings) == 1 and findings[0].severity == Severity.MEDIUM


def test_004_no_logging_block_is_flagged():
    assert len(_run("check_logging", "check_no_logging", [{"Id": "E1"}], config={})) == 1


# -- 005 origin access control ----------------------------------------------

def _dist_with_origin(origin):
    return [{"Id": "E1", "Origins": {"Items": [origin]}}]


def test_005_oac_present_is_clean():
    assert _run("check_origin_access", "check_s3_origin_without_oac",
                _dist_with_origin({"Id": "o1", "S3OriginConfig": {"OriginAccessIdentity": ""},
                                   "OriginAccessControlId": "oac-123"})) == []


def test_005_legacy_oai_present_is_clean():
    assert _run("check_origin_access", "check_s3_origin_without_oac",
                _dist_with_origin({"Id": "o1",
                                   "S3OriginConfig": {"OriginAccessIdentity": "origin-access-identity/cloudfront/E1"},
                                   "OriginAccessControlId": ""})) == []


def test_005_s3_origin_without_oac_or_oai_is_flagged():
    findings = _run("check_origin_access", "check_s3_origin_without_oac",
                    _dist_with_origin({"Id": "o1", "S3OriginConfig": {"OriginAccessIdentity": ""},
                                       "OriginAccessControlId": ""}))
    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "aws-cloudfront-005" and f.severity == Severity.HIGH
    assert "E1/o1" == f.resource_id


def test_005_custom_origin_is_ignored():
    # A custom origin (incl. S3 website endpoint) has no S3OriginConfig: not flagged.
    assert _run("check_origin_access", "check_s3_origin_without_oac",
                _dist_with_origin({"Id": "o1", "CustomOriginConfig": {"HTTPPort": 80}})) == []


# -- error handling ---------------------------------------------------------

@pytest.mark.parametrize("module,func", [
    ("check_waf", "check_no_waf"),
    ("check_encryption_in_transit", "check_http_allowed"),
    ("check_min_tls", "check_weak_min_tls"),
    ("check_logging", "check_no_logging"),
    ("check_origin_access", "check_s3_origin_without_oac"),
])
def test_permission_error_surfaces(module, func):
    with pytest.raises(Exception):
        _run(module, func, [], raise_list="AccessDenied")


def test_004_permission_error_on_get_config_surfaces():
    with pytest.raises(Exception):
        _run("check_logging", "check_no_logging", [{"Id": "E1"}], raise_config="AccessDenied")


# -- compliance mapping -----------------------------------------------------

def test_compliance_mapping():
    from kosty.core import _compliance_data as data
    assert list(data.COMPLIANCE_MAP["aws-cloudfront-001"]["FSBP"]) == ["CloudFront.6"]
    assert list(data.COMPLIANCE_MAP["aws-cloudfront-002"]["FSBP"]) == ["CloudFront.3"]
    assert list(data.COMPLIANCE_MAP["aws-cloudfront-004"]["FSBP"]) == ["CloudFront.5"]
    assert list(data.COMPLIANCE_MAP["aws-cloudfront-005"]["FSBP"]) == ["CloudFront.13"]
    assert "aws-cloudfront-003" not in data.COMPLIANCE_MAP
