"""Lot 211 (3.14, axis C — G3 tier-1 posture): OpenSearch encryption at rest.

aws-exposure-001 flags publicly-reachable OpenSearch domains; it does not flag a
private domain that stores data unencrypted. New check aws-opensearch-001 covers
that gap: a domain with EncryptionAtRestOptions disabled exposes its indexed
data if the storage layer is compromised. Flagged HIGH. Maps to FSBP
Opensearch.1. New service OpenSearch.

Offline: botocore Stubber via StubbedAWS; no network.
"""

from kosty.core.models import Severity
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS

ARN = f"arn:aws:es:us-east-1:{ACCOUNT_ID}:domain/logs"


def _domain(encrypted, name="logs"):
    return {"DomainId": f"{ACCOUNT_ID}/{name}", "DomainName": name,
            "ARN": f"arn:aws:es:us-east-1:{ACCOUNT_ID}:domain/{name}",
            "ClusterConfig": {},
            "EncryptionAtRestOptions": {"Enabled": encrypted}}


def _run(*domains):
    from kosty.providers.aws.services.opensearch.check_no_encryption import check_no_encryption
    aws = StubbedAWS()
    os_ = aws.stub("opensearch")
    os_.add_response("list_domain_names",
                     {"DomainNames": [{"DomainName": d["DomainName"]} for d in domains]}, {})
    if domains:
        os_.add_response("describe_domains", {"DomainStatusList": list(domains)},
                         {"DomainNames": [d["DomainName"] for d in domains]})
    with aws:
        return check_no_encryption(session=aws.session, region=aws.region)


def test_unencrypted_domain_is_flagged():
    findings = _run(_domain(encrypted=False))
    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "aws-opensearch-001"
    assert f.arn == ARN
    assert f.severity == Severity.HIGH
    assert "encrypt" in f.issue.lower()


def test_encrypted_domain_is_clean():
    assert _run(_domain(encrypted=True)) == []


def test_no_domains_is_clean():
    assert _run() == []


def test_mapped_to_fsbp_opensearch_1():
    from kosty.core import _compliance_data as data
    assert data.COMPLIANCE_MAP.get("aws-opensearch-001", {}).get("FSBP") == ("Opensearch.1",)
    assert "Opensearch.1" in data.CONTROLS["FSBP"]
