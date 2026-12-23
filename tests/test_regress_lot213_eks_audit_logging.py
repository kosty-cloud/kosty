"""Lot 213 (3.14, axis C — G3 tier-1 posture): EKS control-plane audit logging.

aws-exposure-001 annotates audit logging only for EKS clusters whose endpoint is
public; a private cluster without audit logging is not reported. New check
aws-eks-001: a cluster whose control-plane 'audit' log type is not enabled
leaves Kubernetes API activity untraceable. Flagged MEDIUM. Maps to FSBP EKS.8.
New service EKS.

Offline: botocore Stubber via StubbedAWS; no network.
"""

from kosty.core.models import Severity
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS

ARN = f"arn:aws:eks:us-east-1:{ACCOUNT_ID}:cluster/prod"


def _run(cluster_logging):
    from kosty.providers.aws.services.eks.check_audit_logging import check_audit_logging
    aws = StubbedAWS()
    eks = aws.stub("eks")
    eks.add_response("list_clusters", {"clusters": ["prod"]}, {})
    eks.add_response("describe_cluster",
                     {"cluster": {"name": "prod", "arn": ARN, "status": "ACTIVE",
                                  "logging": {"clusterLogging": cluster_logging}}},
                     {"name": "prod"})
    with aws:
        return check_audit_logging(session=aws.session, region=aws.region)


def test_audit_logging_disabled_is_flagged():
    findings = _run([{"types": ["api", "authenticator"], "enabled": True},
                     {"types": ["audit"], "enabled": False}])
    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "aws-eks-001"
    assert f.arn == ARN
    assert f.severity == Severity.MEDIUM
    assert "audit" in f.issue.lower()


def test_audit_logging_enabled_is_clean():
    assert _run([{"types": ["audit", "api"], "enabled": True}]) == []


def test_audit_absent_is_flagged():
    # audit not listed at all -> not enabled
    assert len(_run([{"types": ["api"], "enabled": True}])) == 1


def test_mapped_to_fsbp_eks_8():
    from kosty.core import _compliance_data as data
    assert data.COMPLIANCE_MAP.get("aws-eks-001", {}).get("FSBP") == ("EKS.8",)
    assert "EKS.8" in data.CONTROLS["FSBP"]
