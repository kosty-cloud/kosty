from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.services.rds._engines import rds_only
from kosty.providers.aws.sg_utils import security_groups_contained
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-rds-011", service="RDS", provider="aws", finding_type=FindingType.SECURITY, description="Find wide CIDR in RDS security groups")
def check_wide_cidr_sg(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag databases accessible from overly broad IP ranges."""
    rds = session.client('rds', region_name=region)
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        # Neptune and DocumentDB instances too: their VPC security groups control access as
        # an RDS instance's do (Neptune: "Access to the DB instance is ultimately controlled by
        # the security group it uses"); private RDS instances are judged as well
        dbs = [db for db in rds_only(iter_items(rds, 'describe_db_instances', 'DBInstances'),
                                     judged=('neptune', 'docdb'))
               if not excluded_by_tags(db, kwargs)]
        groups = security_groups_contained(ec2, [sg['VpcSecurityGroupId'] for db in dbs
                                             for sg in db.get('VpcSecurityGroups', [])])
        for db in dbs:
            wide = []  # one finding per database, listing every wide source
            for sg in db.get('VpcSecurityGroups', []):
                try:
                    detail = groups.get(sg['VpcSecurityGroupId'])
                    if detail is None:
                        continue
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
