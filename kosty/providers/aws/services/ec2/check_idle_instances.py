from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.services._pricing import (managed_by_note, ACCELERATED_NOTE, billing_note, capacity_reservation_note,
                                                    ec2_monthly, is_accelerated, platform_price_note)
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.cloudwatch_utils import metric_values
from kosty.providers.aws.services._age import created_after
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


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
        instances = [inst for res in iter_items(ec2, 'describe_instances', 'Reservations',
                                                Filters=[{'Name': 'instance-state-name', 'Values': ['running']}])
                     for inst in res['Instances'] if not excluded_by_tags(inst, kwargs)
                     # launched inside the window: not enough history to judge
                     and not created_after(inst.get('LaunchTime'), start)]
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
                        # Idle instances are candidates for termination — full cost is the saving
                        note = billing_note(inst)
                        # A GPU busy on its accelerators leaves the CPU at 1-3%:
                        # low CPU does not show the instance is unused.
                        accelerated = is_accelerated(instance_type)
                        monthly = 0 if (note or accelerated) else ec2_monthly(instance_type)
                        if accelerated:
                            risk = ACCELERATED_NOTE + note + managed_by_note(
                                inst, "lower its desired capacity; a terminated instance is replaced")
                        else:
                            # The note says why nothing is saved (Spot, Capacity
                            # Block, Dedicated Host): no "whole cost saved" then.
                            risk = (("Idle" + note) if note
                                    else "Idle: its whole cost is saved if stopped or terminated")
                            risk += capacity_reservation_note(inst)
                            risk += managed_by_note(inst, "lower its desired capacity; a terminated "
                                                          "instance is replaced")
                            if monthly:
                                risk += platform_price_note(inst)
                            if not note and not monthly:
                                risk += f" (price unknown for {instance_type})"
                        findings.append(Finding(
                            check_id="aws-ec2-002", service="EC2",
                            resource_id=inst['InstanceId'], region=region, account_id=account_id,
                            issue=f"Idle ({round(avg, 1)}% CPU over {days} days, {instance_type})",
                            severity=Severity.MEDIUM if accelerated else Severity.HIGH,
                            finding_type=FindingType.COST,
                            risk=risk,
                            monthly_savings=monthly,
                            details={'instance_type': instance_type, 'avg_cpu': round(avg, 1)},
                        ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
