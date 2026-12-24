"""Lot 214 (3.14, axis C — G4): ECS containers with a writable root filesystem.

New check aws-ecs-002: a container whose root filesystem is writable
(readonlyRootFilesystem not true) lets an attacker who gains code execution
drop tools and persist. Flagged MEDIUM, one finding per offending container.
Maps to FSBP ECS.5.

The task-definition target set (latest ACTIVE revision of each family + every
revision a running service uses) is shared with ecs-001 via ecs/_task_defs.py;
this lot refactors ecs-001 onto that helper (behaviour unchanged).

Offline: botocore Stubber via StubbedAWS; no network.
"""

from kosty.core.models import Severity
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS

TD_ARN = f"arn:aws:ecs:us-east-1:{ACCOUNT_ID}:task-definition/web:3"


def _run(containers):
    from kosty.providers.aws.services.ecs.check_readonly_rootfs import check_readonly_rootfs
    aws = StubbedAWS()
    ecs = aws.stub("ecs")
    ecs.add_response("list_task_definition_families", {"families": ["web"]}, {"status": "ACTIVE"})
    ecs.add_response("list_clusters", {"clusterArns": []}, {})
    ecs.add_response("describe_task_definition",
                     {"taskDefinition": {"taskDefinitionArn": TD_ARN, "family": "web",
                                         "revision": 3, "containerDefinitions": containers}},
                     {"taskDefinition": "web"})
    with aws:
        return check_readonly_rootfs(session=aws.session, region=aws.region)


def test_writable_rootfs_is_flagged():
    findings = _run([{"name": "app", "readonlyRootFilesystem": False},
                     {"name": "sidecar", "readonlyRootFilesystem": True}])
    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "aws-ecs-002"
    assert f.arn == TD_ARN
    assert f.severity == Severity.MEDIUM
    assert "app" in f.resource_id
    assert "sidecar" not in f.resource_id


def test_absent_flag_is_writable():
    # readonlyRootFilesystem not set -> writable (the default)
    assert len(_run([{"name": "app"}])) == 1


def test_all_readonly_is_clean():
    assert _run([{"name": "app", "readonlyRootFilesystem": True}]) == []


def test_mapped_to_fsbp_ecs_5():
    from kosty.core import _compliance_data as data
    assert data.COMPLIANCE_MAP.get("aws-ecs-002", {}).get("FSBP") == ("ECS.5",)
    assert "ECS.5" in data.CONTROLS["FSBP"]
