"""Shared task-definition target collection for the ECS checks.

The checks judge the latest ACTIVE revision of each task-definition family, plus
every revision a running service still uses (an older ACTIVE revision keeps
running after a newer one is registered). Each task definition is described and
yielded once.
"""

from typing import Any, Callable, Iterator, Tuple, TYPE_CHECKING

from kosty.providers.aws.pagination import iter_items

if TYPE_CHECKING:  # annotations only
    import boto3


def iter_target_task_definitions(ecs: 'boto3.client',
                                 on_error: Callable[[Exception], Any]) -> Iterator[Tuple[str, str, dict]]:
    """Yield ``(label, arn, task_definition)`` for each target task definition, once.

    *on_error* receives any contained exception (usually ``handle_check_error``)
    so one family, cluster or revision that cannot be read does not hide the rest.
    """
    targets = []
    try:
        for page in ecs.get_paginator('list_task_definition_families').paginate(status='ACTIVE'):
            targets.extend((family, family) for family in page['families'])
    except Exception as exc:
        on_error(exc)
    try:
        clusters = list(iter_items(ecs, 'list_clusters', 'clusterArns'))
    except Exception as exc:
        on_error(exc)
        clusters = []
    for cluster in clusters:
        try:   # one cluster deleted meanwhile does not hide the others' revisions
            arns = list(iter_items(ecs, 'list_services', 'serviceArns', cluster=cluster))
            for start in range(0, len(arns), 10):  # DescribeServices takes 10 services
                for svc in ecs.describe_services(cluster=cluster,
                                                 services=arns[start:start + 10]).get('services', []):
                    if svc.get('taskDefinition'):
                        targets.append((svc['taskDefinition'], None))
        except Exception as exc:
            on_error(exc)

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
            yield label, arn, td
        except Exception as exc:
            on_error(exc)
            continue
