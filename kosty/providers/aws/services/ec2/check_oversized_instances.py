from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.services._pricing import (managed_by_note, billing_note, capacity_reservation_note, downsize, ec2_monthly,
                                                    platform_price_note)
from kosty.core.tag_utils import excluded_by_tags
from kosty.core.config import resolve_threshold
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.cloudwatch_utils import metric_values, metric_window_days
from kosty.providers.aws.services._age import created_after
from kosty.providers.aws.services._pricing import fits_burst_baseline, is_accelerated, is_smallest_size
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-ec2-003", service="EC2", provider="aws", finding_type=FindingType.COST, description="Find oversized instances (<20% CPU)")
def check_oversized_instances(session: 'boto3.Session', region: str, days=14, **kwargs) -> List[Finding]:
    """Flag instances consistently underutilizing their allocated compute."""
    ec2 = session.client('ec2', region_name=region)
    cw = session.client('cloudwatch', region_name=region)
    account_id = get_account_id(session)
    cpu_threshold = resolve_threshold(kwargs, 'cpu_threshold', 'ec2_cpu', 20)
    findings = []
    try:
        end = datetime.now(timezone.utc)
        days = metric_window_days(days)   # at most the 455 days CloudWatch keeps
        start = end - timedelta(days=days)
        instances = [inst for res in iter_items(ec2, 'describe_instances', 'Reservations',
                                                Filters=[{'Name': 'instance-state-name', 'Values': ['running']}])
                     for inst in res['Instances'] if not excluded_by_tags(inst, kwargs)
                     # launched inside the window: not enough history to judge
                     and not created_after(inst.get('LaunchTime'), start)
                     and not is_smallest_size(inst.get('InstanceType', ''))  # nothing smaller to move to
                     # GPU / accelerator instances: low CPU says nothing about their size
                     and not is_accelerated(inst.get('InstanceType', ''))]
        # One GetMetricData call per 500 instances instead of one call per instance.
        cpu = metric_values(cw, [(i['InstanceId'], 'AWS/EC2', 'CPUUtilization',
                                  [{'Name': 'InstanceId', 'Value': i['InstanceId']}]) for i in instances],
                            start, end, 3600, 'Average')
        for inst in instances:
            try:
                values = cpu.get(inst['InstanceId'], [])
                if values:
                    avg = sum(values) / len(values)
                    if avg < cpu_threshold:
                        instance_type = inst['InstanceType']
                        # Downsizing to the next smaller type saves roughly 50% of the current cost
                        # A Capacity Reservation stays billed at its size: downsizing
                        # alone adds the smaller instance on top.
                        note = billing_note(inst) or capacity_reservation_note(inst)
                        saving, target = downsize(instance_type, ec2_monthly)
                        if not fits_burst_baseline(instance_type, target, avg):
                            continue  # above the smaller size's CPU baseline: surplus credits or throttling
                        savings = 0 if note else saving
                        risk = f"Low CPU — downsize to {target or 'a smaller type'}" + note \
                            + managed_by_note(inst, 'oversized')
                        if not note and not savings:
                            risk += f" (price unknown for {instance_type})"
                        elif savings:
                            risk += platform_price_note(inst)
                        findings.append(Finding(
                            check_id="aws-ec2-003", service="EC2",
                            resource_id=inst['InstanceId'], region=region, account_id=account_id,
                            issue=f"Oversized ({round(avg, 1)}% CPU, {instance_type})",
                            severity=Severity.HIGH, finding_type=FindingType.COST,
                            risk=risk,
                            monthly_savings=savings,
                            details={'instance_type': instance_type, 'avg_cpu': round(avg, 1)},
                        ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
