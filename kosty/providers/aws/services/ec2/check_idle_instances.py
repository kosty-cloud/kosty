from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.services._pricing import (managed_by_note, ACCELERATED_NOTE, billing_note, capacity_reservation_note,
                                                    ec2_monthly, is_accelerated, platform_price_note)
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.cloudwatch_utils import metric_values, metric_window_days
from kosty.providers.aws.services._age import created_after
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


# Low CPU is not idle on its own: a NAT, proxy, VPN or bastion instance moves
# gigabytes a day at 1-2% CPU. Trusted Advisor's "Low utilization Amazon EC2
# instances" also requires network I/O of 5 MB or less a day.
NETWORK_IDLE_BYTES_PER_DAY = 5_000_000


@register_check(check_id="aws-ec2-002", service="EC2", provider="aws", finding_type=FindingType.COST, description="Find idle instances (<5% CPU, <=5 MB network a day)")
def check_idle_instances(session: 'boto3.Session', region: str, days=7, cpu_threshold=5, **kwargs) -> List[Finding]:
    """Flag running instances barely using any CPU and moving almost no data.

    Average CPU below ``cpu_threshold`` and NetworkIn + NetworkOut of at most
    NETWORK_IDLE_BYTES_PER_DAY a day over the window. A network metric
    CloudWatch could not answer leaves the instance unreported.
    """
    ec2 = session.client('ec2', region_name=region)
    cw = session.client('cloudwatch', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        end = datetime.now(timezone.utc)
        days = metric_window_days(days)   # at most the 455 days CloudWatch keeps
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
        # Network I/O only for the low-CPU instances (one batched call).
        low_cpu = [i['InstanceId'] for i in instances
                   if cpu.get(i['InstanceId']) and _mean(cpu[i['InstanceId']]) < cpu_threshold]
        network = metric_values(cw, [((instance_id, name), 'AWS/EC2', name,
                                      [{'Name': 'InstanceId', 'Value': instance_id}])
                                     for instance_id in low_cpu for name in _NETWORK_METRICS],
                                start, end, 86400, 'Sum') if low_cpu else {}
        for inst in instances:
            try:
                values = cpu.get(inst['InstanceId'], [])
                if values:
                    avg = _mean(values)
                    keys = [(inst['InstanceId'], name) for name in _NETWORK_METRICS]
                    if avg < cpu_threshold and any(key not in network for key in keys):
                        continue  # network unknown (error recorded): not shown idle
                    network_bytes = sum(sum(network.get(key, [])) for key in keys)
                    if avg < cpu_threshold and network_bytes <= NETWORK_IDLE_BYTES_PER_DAY * days:
                        instance_type = inst['InstanceType']
                        # Idle instances are candidates for termination — full cost is the saving
                        note = billing_note(inst)
                        # A GPU busy on its accelerators leaves the CPU at 1-3%:
                        # low CPU does not show the instance is unused.
                        accelerated = is_accelerated(instance_type)
                        monthly = 0 if (note or accelerated) else ec2_monthly(instance_type)
                        if accelerated:
                            risk = (ACCELERATED_NOTE + note + capacity_reservation_note(inst)
                                    + managed_by_note(inst, 'idle'))
                        else:
                            # The note says why nothing is saved (Spot, Capacity
                            # Block, Dedicated Host): no "whole cost saved" then.
                            risk = (("Idle" + note) if note
                                    else "Idle: its whole cost is saved if stopped or terminated")
                            risk += capacity_reservation_note(inst)
                            risk += managed_by_note(inst, 'idle')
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
                            details={'instance_type': instance_type, 'avg_cpu': round(avg, 1),
                                     'network_bytes_per_day': round(network_bytes / days)},
                        ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


_NETWORK_METRICS = ('NetworkIn', 'NetworkOut')


def _mean(values) -> float:
    return sum(values) / len(values)
