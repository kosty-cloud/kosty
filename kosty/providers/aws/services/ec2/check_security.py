from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_instances, iter_items
from kosty.providers.aws.cloudwatch_utils import metric_values
from kosty.providers.aws.services._age import created_after
from kosty.providers.aws.services._pricing import fits_burst_baseline, is_accelerated, is_smallest_size, next_smaller_size
from kosty.core.config import resolve_threshold
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


def _parse_ami_date(value):
    """Parse an AMI CreationDate ('2025-01-02T03:04:05.000Z') as an aware datetime."""
    for fmt in ('%Y-%m-%dT%H:%M:%S.%fZ', '%Y-%m-%dT%H:%M:%SZ'):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            continue
    return None


@register_check(check_id="aws-ec2-010", service="EC2", provider="aws", finding_type=FindingType.SECURITY, description="Find instances using IMDSv1")
def check_imdsv1(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag instances vulnerable to SSRF-based credential theft (Capital One vector)."""
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        live = [{'Name': 'instance-state-name', 'Values': ['pending', 'running', 'stopping', 'stopped']}]
        for res in iter_items(ec2, 'describe_instances', 'Reservations', Filters=live):
            for inst in res['Instances']:
                if excluded_by_tags(inst, kwargs):
                    continue
                options = inst.get('MetadataOptions', {})
                if options.get('HttpEndpoint') == 'disabled':
                    continue  # no metadata service at all: nothing to steal
                tokens = options.get('HttpTokens', 'optional')
                if tokens == 'optional':
                    findings.append(Finding(
                        check_id="aws-ec2-010", service="EC2",
                        resource_id=inst['InstanceId'], region=region, account_id=account_id,
                        issue=f"IMDSv1 enabled ({inst['InstanceType']})",
                        severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                        risk="SSRF attacks can steal instance credentials",
                    ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


@register_check(check_id="aws-ec2-011", service="EC2", provider="aws", finding_type=FindingType.SECURITY, description="Find instances with unencrypted EBS volumes")
def check_unencrypted_ebs(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag instances with at least one unencrypted attached volume."""
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        instances = [inst for res in iter_items(ec2, 'describe_instances', 'Reservations')
                     for inst in res['Instances'] if not excluded_by_tags(inst, kwargs)]
        # One listing of the unencrypted attached volumes instead of one
        # DescribeVolumes per attached volume. A filter, not VolumeIds: a
        # volume deleted meanwhile would fail a call listing it by id.
        volumes = {vol['VolumeId']: vol for vol in iter_items(
            ec2, 'describe_volumes', 'Volumes',
            Filters=[{'Name': 'encrypted', 'Values': ['false']},
                     {'Name': 'status', 'Values': ['in-use']}])} if instances else {}
        for inst in instances:
            for bdm in inst.get('BlockDeviceMappings', []):
                vol_id = bdm.get('Ebs', {}).get('VolumeId')
                if vol_id in volumes:
                    try:
                        vol = volumes[vol_id]
                        if not vol.get('Encrypted', False):
                            findings.append(Finding(
                                check_id="aws-ec2-011", service="EC2",
                                resource_id=inst['InstanceId'], region=region, account_id=account_id,
                                issue="Unencrypted EBS volume attached",
                                severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                                risk="Data exposure if storage compromised",
                            ))
                            break
                    except Exception as _exc:
                        handle_check_error(_exc)
                        continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


@register_check(check_id="aws-ec2-012", service="EC2", provider="aws", finding_type=FindingType.SECURITY, description="Find instances with no recent AMI backup")
def check_no_recent_backup(session: 'boto3.Session', region: str, days=30, **kwargs) -> List[Finding]:
    """Flag instances without a recent AMI — no recovery point available."""
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
        # Fetch all account AMIs once, build a set of source instance IDs.
        # CreateImage records the source in the image's SourceInstanceId
        # field (not a tag); AWS Backup / DLM tag it, so both are read.
        recent_instance_ids = set()
        for img in iter_items(ec2, 'describe_images', 'Images', Owners=['self']):
            created = _parse_ami_date(img.get('CreationDate', ''))
            if created is None or created <= cutoff:
                continue
            if img.get('State') != 'available':
                continue   # a failed (or still pending) AMI is no recovery point (lot 188)
            if img.get('SourceInstanceId'):
                recent_instance_ids.add(img['SourceInstanceId'])
            for tag in img.get('Tags', []):
                if tag['Key'] in ('SourceInstanceId', 'aws:backup:source-resource', 'instance-id'):
                    recent_instance_ids.add(tag['Value'].split('/')[-1])
            name = img.get('Name', '')
            if name.startswith('i-'):
                recent_instance_ids.add(name.split()[0])
        live = [{'Name': 'instance-state-name', 'Values': ['pending', 'running', 'stopping', 'stopped']}]
        for inst in iter_instances(ec2, Filters=live):
            if excluded_by_tags(inst, kwargs):
                continue
            if inst['InstanceId'] not in recent_instance_ids:
                findings.append(Finding(
                    check_id="aws-ec2-012", service="EC2",
                    resource_id=inst['InstanceId'], region=region, account_id=account_id,
                    issue=f"No AMI backup in {days}+ days",
                    severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                    risk="No recovery point available",
                ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


@register_check(check_id="aws-ec2-013", service="EC2", provider="aws", finding_type=FindingType.SECURITY, description="Find instances that are both IMDSv1 and oversized")
def check_imdsv1_oversized(session: 'boto3.Session', region: str, days=14, **kwargs) -> List[Finding]:
    """Cross-reference: SSRF-vulnerable AND wasting money — highest remediation priority."""
    ec2 = session.client('ec2', region_name=region)
    cw = session.client('cloudwatch', region_name=region)
    account_id = get_account_id(session)
    cpu_threshold = resolve_threshold(kwargs, 'cpu_threshold', 'ec2_cpu', 20)
    findings = []
    try:
        end = datetime.now(timezone.utc)
        start = end - timedelta(days=days)
        candidates = []
        for res in iter_items(ec2, 'describe_instances', 'Reservations', Filters=[{'Name': 'instance-state-name', 'Values': ['running']}]):
            for inst in res['Instances']:
                if excluded_by_tags(inst, kwargs):
                    continue
                options = inst.get('MetadataOptions', {})
                if options.get('HttpEndpoint') == 'disabled' or options.get('HttpTokens', 'optional') != 'optional':
                    continue
                if (created_after(inst.get('LaunchTime'), start) or is_smallest_size(inst.get('InstanceType', ''))
                        or is_accelerated(inst.get('InstanceType', ''))):
                    continue  # too new, nothing smaller, or a GPU whose use low CPU does not show
                candidates.append(inst)
        cpu = metric_values(cw, [(i['InstanceId'], 'AWS/EC2', 'CPUUtilization',
                                  [{'Name': 'InstanceId', 'Value': i['InstanceId']}]) for i in candidates],
                            start, end, 3600, 'Average') if candidates else {}
        for inst in candidates:
            try:
                values = cpu.get(inst['InstanceId'], [])
                if values:
                    avg = sum(values) / len(values)
                    itype = inst.get('InstanceType', '')
                    # a burstable above the smaller size's CPU baseline is not oversized (ec2-003)
                    if avg < cpu_threshold and fits_burst_baseline(itype, next_smaller_size(itype), avg):
                        findings.append(Finding(
                            check_id="aws-ec2-013", service="EC2",
                            resource_id=inst['InstanceId'], region=region, account_id=account_id,
                            issue=f"IMDSv1 + Oversized ({round(avg, 1)}% CPU) — remediate first",
                            severity=Severity.CRITICAL, finding_type=FindingType.SECURITY,
                            risk="SSRF-vulnerable instance wasting money — highest priority",
                        ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
