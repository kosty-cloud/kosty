"""Lot 212 (3.14, axis C — G3 tier-1 posture): Redshift encryption at rest.

aws-exposure-001 flags publicly-accessible Redshift clusters; it does not flag a
private cluster whose data is unencrypted. New check aws-redshift-001: a cluster
with Encrypted false stores its data unencrypted at rest. Flagged HIGH. Maps to
FSBP Redshift.10. New service Redshift.

Offline: botocore Stubber via StubbedAWS; no network.
"""

from kosty.core.models import Severity
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS


def _run(*clusters):
    from kosty.providers.aws.services.redshift.check_no_encryption import check_no_encryption
    aws = StubbedAWS()
    rs = aws.stub("redshift")
    rs.add_response("describe_clusters", {"Clusters": list(clusters)}, {})
    with aws:
        return check_no_encryption(session=aws.session, region=aws.region)


def _cluster(encrypted, cid="analytics"):
    return {"ClusterIdentifier": cid, "Encrypted": encrypted, "NodeType": "ra3.xlplus",
            "ClusterStatus": "available"}


def test_unencrypted_cluster_is_flagged():
    findings = _run(_cluster(encrypted=False))
    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "aws-redshift-001"
    assert f.arn == f"arn:aws:redshift:us-east-1:{ACCOUNT_ID}:cluster:analytics"
    assert f.severity == Severity.HIGH
    assert "encrypt" in f.issue.lower()


def test_encrypted_cluster_is_clean():
    assert _run(_cluster(encrypted=True)) == []


def test_no_clusters_is_clean():
    assert _run() == []


def test_mapped_to_fsbp_redshift_10():
    from kosty.core import _compliance_data as data
    assert data.COMPLIANCE_MAP.get("aws-redshift-001", {}).get("FSBP") == ("Redshift.10",)
    assert "Redshift.10" in data.CONTROLS["FSBP"]
