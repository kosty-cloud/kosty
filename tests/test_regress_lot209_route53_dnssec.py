"""Lot 209 (3.14, axis C — G2): Route 53 public hosted zones without DNSSEC.

New check aws-route53-002: a public hosted zone without DNSSEC signing can be
spoofed via DNS cache poisoning — resolvers cannot verify the answers are
authentic. Flagged LOW (advisory hardening). Private zones are not checked
(DNSSEC does not apply). Route 53 is global, so this runs once. No exact
CIS/FSBP control, so no compliance id.

Offline: botocore Stubber via StubbedAWS; no network.
"""

from kosty.core.models import Severity
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS


def _run(zones, dnssec_by_zone):
    """zones: list of (id, name, private). dnssec_by_zone: {id: serving_signature}."""
    from kosty.providers.aws.services.route53.check_dnssec import check_dnssec
    aws = StubbedAWS()
    r53 = aws.stub("route53")
    r53.add_response("list_hosted_zones", {"HostedZones": [
        {"Id": zid, "Name": name, "Config": {"PrivateZone": private},
         "CallerReference": "ref", "ResourceRecordSetCount": 2}
        for zid, name, private in zones],
        "Marker": "", "IsTruncated": False, "MaxItems": "100"}, {})
    for zid, name, private in zones:
        if not private:
            r53.add_response("get_dnssec",
                             {"Status": {"ServeSignature": dnssec_by_zone[zid]},
                              "KeySigningKeys": []},
                             {"HostedZoneId": zid})
    with aws:
        return check_dnssec(session=aws.session, region=aws.region)


def test_public_zone_without_dnssec_is_flagged():
    findings = _run([("/hostedzone/Z1", "example.com.", False)],
                    {"/hostedzone/Z1": "NOT_SIGNING"})
    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "aws-route53-002"
    assert f.severity == Severity.LOW
    assert "dnssec" in f.issue.lower()
    assert "example.com" in (f.resource_id + f.issue)


def test_public_zone_with_dnssec_is_clean():
    assert _run([("/hostedzone/Z1", "example.com.", False)],
                {"/hostedzone/Z1": "SIGNING"}) == []


def test_private_zone_is_not_checked():
    # no get_dnssec stub for a private zone -> a call would raise (strict stubber)
    assert _run([("/hostedzone/Z2", "internal.", True)], {}) == []


def test_not_mapped_to_any_framework():
    from kosty.core import _compliance_data as data
    assert "aws-route53-002" not in data.COMPLIANCE_MAP
