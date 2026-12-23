from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.services.ecs._task_defs import iter_target_task_definitions
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-ecs-002",
    service="ECS",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Find ECS containers with a writable root filesystem",
)
def check_readonly_rootfs(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag containers whose root filesystem is writable.

    Without ``readonlyRootFilesystem`` an attacker who gains code execution in
    the container can write to its filesystem — drop tools, tamper with binaries,
    persist. A read-only root filesystem removes that foothold. FSBP ECS.5.
    """
    ecs = session.client('ecs', region_name=region)
    account_id = get_account_id(session)
    findings = []
    for label, arn, td in iter_target_task_definitions(ecs, handle_check_error):
        for container in td.get('containerDefinitions', []):
            if container.get('readonlyRootFilesystem'):
                continue
            findings.append(Finding(
                check_id="aws-ecs-002", service="ECS",
                resource_id=f"{label}:{container['name']}",
                region=region, account_id=account_id,
                issue=f'Container "{container["name"]}" root filesystem is writable',
                severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                risk="Code execution in the container can write to its filesystem and persist",
                arn=arn,
            ))
    return findings
