"""Lot 215 (3.14, axis C — G4): ECR private repository posture.

aws-exposure-001 covers public ECR repositories; private-repository posture is
not checked. Two added (new service ECR):
- aws-ecr-001: image scanning not configured (scanOnPush false) — images are
  not scanned for known CVEs on push. MEDIUM. FSBP ECR.1.
- aws-ecr-002: tag mutability MUTABLE — an image tag can be overwritten, so a
  pulled tag is not guaranteed to be the reviewed image. LOW. FSBP ECR.2.

Offline: botocore Stubber via StubbedAWS; no network.
"""

from kosty.core.models import Severity
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS

ARN = f"arn:aws:ecr:us-east-1:{ACCOUNT_ID}:repository/app"


def _repo(scan_on_push=True, mutability="IMMUTABLE", name="app"):
    return {"repositoryName": name,
            "repositoryArn": f"arn:aws:ecr:us-east-1:{ACCOUNT_ID}:repository/{name}",
            "imageScanningConfiguration": {"scanOnPush": scan_on_push},
            "imageTagMutability": mutability}


def _run(check_name, *repos):
    import importlib
    mod = importlib.import_module(f"kosty.providers.aws.services.ecr.{check_name}")
    func = getattr(mod, check_name)
    aws = StubbedAWS()
    ecr = aws.stub("ecr")
    ecr.add_response("describe_repositories", {"repositories": list(repos)}, {})
    with aws:
        return func(session=aws.session, region=aws.region)


# ecr-001 scan on push

def test_scan_on_push_disabled_is_flagged():
    findings = _run("check_image_scanning", _repo(scan_on_push=False))
    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "aws-ecr-001"
    assert f.arn == ARN
    assert f.severity == Severity.MEDIUM
    assert "scan" in f.issue.lower()


def test_scan_on_push_enabled_is_clean():
    assert _run("check_image_scanning", _repo(scan_on_push=True)) == []


# ecr-002 tag immutability

def test_mutable_tags_is_flagged():
    findings = _run("check_tag_immutability", _repo(mutability="MUTABLE"))
    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "aws-ecr-002"
    assert f.severity == Severity.LOW
    assert "tag" in f.issue.lower()


def test_immutable_tags_is_clean():
    assert _run("check_tag_immutability", _repo(mutability="IMMUTABLE")) == []


# compliance mapping

def test_mapped_to_fsbp_ecr_1_and_2():
    from kosty.core import _compliance_data as data
    assert data.COMPLIANCE_MAP.get("aws-ecr-001", {}).get("FSBP") == ("ECR.1",)
    assert data.COMPLIANCE_MAP.get("aws-ecr-002", {}).get("FSBP") == ("ECR.2",)
    assert "ECR.1" in data.CONTROLS["FSBP"] and "ECR.2" in data.CONTROLS["FSBP"]
