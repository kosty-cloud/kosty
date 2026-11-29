from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from typing import List


@register_check(check_id="aws-rds-011", service="RDS", provider="aws", finding_type=FindingType.SECURITY, description="Find wide CIDR in RDS security groups")
def check_wide_cidr_sg(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag databases accessible from overly broad IP ranges."""
    rds = session.client('rds', region_name=region)
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for db in iter_items(rds, 'describe_db_instances', 'DBInstances'):
            if excluded_by_tags(db, kwargs):
                continue
            wide = []  # one finding per database, listing every wide source
            for sg in db.get('VpcSecurityGroups', []):
                try:
                    detail = ec2.describe_security_groups(GroupIds=[sg['VpcSecurityGroupId']])['SecurityGroups'][0]
                    for rule in detail.get('IpPermissions', []):
                        for ip in rule.get('IpRanges', []):
                            cidr = ip.get('CidrIp', '')
                            if '/' in cidr and int(cidr.split('/')[1]) <= 16 and cidr not in wide:
                                wide.append(cidr)
                        for ip in rule.get('Ipv6Ranges', []):
                            cidr = ip.get('CidrIpv6', '')
                            if '/' in cidr and int(cidr.split('/')[1]) <= 48 and cidr not in wide:
                                wide.append(cidr)
                except Exception as _exc:
                    handle_check_error(_exc)
                    continue
            if wide:
                findings.append(Finding(
                    check_id="aws-rds-011", service="RDS",
                    resource_id=db['DBInstanceIdentifier'], region=region, account_id=account_id,
                    issue=f"SG allows {', '.join(wide)}", severity=Severity.HIGH,
                    finding_type=FindingType.SECURITY, risk="Overly permissive network access", arn=db['DBInstanceArn'],
                ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
