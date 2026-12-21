from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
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

    # The latest revision of each family, plus every revision a service is
    # still running (an older ACTIVE revision keeps running after a new one is
    # registered).
    targets = []
    try:
        paginator = ecs.get_paginator('list_task_definition_families')
        for page in paginator.paginate(status='ACTIVE'):
            targets.extend((family, family) for family in page['families'])
    except Exception as _exc:
        handle_check_error(_exc)
    try:
        clusters = list(iter_items(ecs, 'list_clusters', 'clusterArns'))
    except Exception as _exc:
        handle_check_error(_exc)
        clusters = []
    for cluster in clusters:
        try:   # one cluster deleted meanwhile does not hide the others' revisions
            arns = list(iter_items(ecs, 'list_services', 'serviceArns', cluster=cluster))
            for start in range(0, len(arns), 10):  # DescribeServices takes 10 services
                for svc in ecs.describe_services(cluster=cluster, services=arns[start:start + 10]).get('services', []):
                    if svc.get('taskDefinition'):
                        targets.append((svc['taskDefinition'], None))
        except Exception as _exc:
            handle_check_error(_exc)

    asked, described = set(), set()
    for ref, family in targets:
        if ref in asked or ref in described:
            continue  # same service revision, or the family's latest already read
        asked.add(ref)
        try:
            td = ecs.describe_task_definition(taskDefinition=ref)['taskDefinition']
            arn = td.get('taskDefinitionArn', '')
            if arn in described:
                continue
            described.add(arn)
            label = family or f"{td.get('family', ref)}:{td.get('revision', '')}"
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
        except Exception as _exc:
            handle_check_error(_exc)
            continue

    return findings
