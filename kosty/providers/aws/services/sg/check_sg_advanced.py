from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.sg_utils import covered_ports, describe_sources, format_ranges, is_world_open, rule_port_range
from typing import List


@register_check(check_id="aws-sg-004", service="SG", provider="aws", finding_type=FindingType.SECURITY, description="Find SGs with database ports open to 0.0.0.0/0")
def check_database_ports_open(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag SGs exposing MySQL, PostgreSQL, MSSQL, MongoDB to the internet."""
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    db_ports = [3306, 5432, 1433, 27017]
    try:
        for sg in iter_items(ec2, 'describe_security_groups', 'SecurityGroups'):
            if excluded_by_tags(sg, kwargs):
                continue
            for rule in sg.get('IpPermissions', []):
                if covered_ports(rule, db_ports) and is_world_open(rule):
                    findings.append(Finding(
                        check_id="aws-sg-004", service="SG",
                        resource_id=sg['GroupId'], region=region, account_id=account_id,
                        issue=(f"Database ports open to {describe_sources(rule)}"
                               f" (ports {format_ranges([rule_port_range(rule)])})"),
                        severity=Severity.CRITICAL, finding_type=FindingType.SECURITY,
                        risk="Direct database access from the internet",
                        resource_name=sg.get('GroupName', ''),
                    ))
                    break
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


@register_check(check_id="aws-sg-005", service="SG", provider="aws", finding_type=FindingType.SECURITY, description="Find SGs with wide CIDR rules (>=/16)")
def check_wide_cidr_rules(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag overly permissive CIDR ranges granting access to huge IP blocks."""
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for sg in iter_items(ec2, 'describe_security_groups', 'SecurityGroups'):
            if excluded_by_tags(sg, kwargs):
                continue
            for rule in sg.get('IpPermissions', []):
                for ip_range in rule.get('IpRanges', []):
                    cidr = ip_range.get('CidrIp', '')
                    if '/' in cidr:
                        prefix = int(cidr.split('/')[1])
                        if prefix <= 16 and cidr != '0.0.0.0/0':
                            findings.append(Finding(
                                check_id="aws-sg-005", service="SG",
                                resource_id=sg['GroupId'], region=region, account_id=account_id,
                                issue=f"Wide CIDR rule: {cidr} (/{prefix})",
                                severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                                risk="65K+ IPs can reach this resource",
                                resource_name=sg.get('GroupName', ''),
                            ))
                            break
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


@register_check(check_id="aws-sg-006", service="SG", provider="aws", finding_type=FindingType.SECURITY, description="Find overly complex security groups (50+ rules)")
def check_complex_security_groups(session: 'boto3.Session', region: str, rule_threshold=50, **kwargs) -> List[Finding]:
    """Flag SGs with too many rules — hard to audit and likely misconfigured."""
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for sg in iter_items(ec2, 'describe_security_groups', 'SecurityGroups'):
            if excluded_by_tags(sg, kwargs):
                continue
            total_rules = len(sg.get('IpPermissions', [])) + len(sg.get('IpPermissionsEgress', []))
            if total_rules >= rule_threshold:
                findings.append(Finding(
                    check_id="aws-sg-006", service="SG",
                    resource_id=sg['GroupId'], region=region, account_id=account_id,
                    issue=f"Complex SG with {total_rules} rules",
                    severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                    risk="Difficult to audit — likely contains stale or conflicting rules",
                    resource_name=sg.get('GroupName', ''),
                ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
