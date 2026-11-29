from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.services._pricing import ec2_monthly
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from typing import List


@register_check(check_id="aws-ec2-002", service="EC2", provider="aws", finding_type=FindingType.COST, description="Find idle instances (<5% CPU)")
def check_idle_instances(session: 'boto3.Session', region: str, days=7, cpu_threshold=5, **kwargs) -> List[Finding]:
    """Flag running instances barely using any CPU."""
    ec2 = session.client('ec2', region_name=region)
    cw = session.client('cloudwatch', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        end = datetime.now(timezone.utc)
        start = end - timedelta(days=days)
        for res in iter_items(ec2, 'describe_instances', 'Reservations', Filters=[{'Name': 'instance-state-name', 'Values': ['running']}]):
            for inst in res['Instances']:
                if excluded_by_tags(inst, kwargs):
                    continue
                try:
                    metrics = cw.get_metric_statistics(
                        Namespace='AWS/EC2', MetricName='CPUUtilization',
                        Dimensions=[{'Name': 'InstanceId', 'Value': inst['InstanceId']}],
                        StartTime=start, EndTime=end, Period=3600, Statistics=['Average']
                    )
                    if metrics['Datapoints']:
                        avg = sum(dp['Average'] for dp in metrics['Datapoints']) / len(metrics['Datapoints'])
                        if avg < cpu_threshold:
                            instance_type = inst['InstanceType']
                            # Idle instances are candidates for termination — full cost is the saving
                            findings.append(Finding(
                                check_id="aws-ec2-002", service="EC2",
                                resource_id=inst['InstanceId'], region=region, account_id=account_id,
                                issue=f"Idle ({round(avg, 1)}% CPU over {days} days, {instance_type})",
                                severity=Severity.HIGH, finding_type=FindingType.COST,
                                risk="80-95% of instance cost wasted",
                                monthly_savings=ec2_monthly(instance_type),
                                details={'instance_type': instance_type, 'avg_cpu': round(avg, 1)},
                            ))
                except Exception as _exc:
                    handle_check_error(_exc)
                    continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
