from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.services.ecs._task_defs import iter_target_task_definitions
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-ecs-001",
    service="ECS",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Find task definitions with privileged containers",
)
def check_privileged_tasks(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag containers running in privileged mode — container escape risk."""
    ecs = session.client('ecs', region_name=region)
    account_id = get_account_id(session)
    findings = []
    for label, arn, td in iter_target_task_definitions(ecs, handle_check_error):
        for container in td.get('containerDefinitions', []):
            if container.get('privileged', False):
                findings.append(Finding(
                    check_id="aws-ecs-001", service="ECS",
                    resource_id=f"{label}:{container['name']}",
                    region=region, account_id=account_id,
                    issue=f'Container "{container["name"]}" runs in privileged mode',
                    severity=Severity.CRITICAL, finding_type=FindingType.SECURITY,
                    risk="Full host access — container escape leads to node compromise",
                    arn=arn,
                ))
    return findings
