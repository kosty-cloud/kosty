from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.services.rds._engines import rds_only
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3

# Oldest engine major version still in RDS *standard* support, per exact
# engine name (reviewed 2026-11 against the RDS / Aurora release calendars;
# older majors are end-of-life or in paid Extended Support). Prefix matching
# used to miss MySQL 5.7.x and PostgreSQL 11.x-13, and 'mysql' also matched
# aurora-mysql.
MIN_SUPPORTED_VERSION = {
    'mysql': (8, 4),
    'postgres': (14,),
    'mariadb': (10, 6),
    'aurora-mysql': (8, 0),  # EngineVersion is '<mysql compat>.mysql_aurora.<x>'; 5.7 = Aurora v2 (EOL)
    'aurora-postgresql': (14,),
    'oracle-ee': (19,), 'oracle-se2': (19,), 'oracle-ee-cdb': (19,), 'oracle-se2-cdb': (19,),
    # SQL Server 2016 (13.00) left support on 2026-07-14: 2017 (14.00) is the oldest
    'sqlserver-ee': (14,), 'sqlserver-se': (14,), 'sqlserver-ex': (14,), 'sqlserver-web': (14,),
    'sqlserver-dev-ee': (14,),   # Developer Edition (2025)
    # RDS Custom: same engines, same support calendar
    'custom-sqlserver-ee': (14,), 'custom-sqlserver-se': (14,), 'custom-sqlserver-web': (14,),
    'custom-sqlserver-dev': (14,), 'custom-oracle-ee': (19,), 'custom-oracle-ee-cdb': (19,),
    'custom-oracle-se2': (19,), 'custom-oracle-se2-cdb': (19,),
}


def _version_tuple(version: str):
    parts = []
    for piece in str(version).split('.')[:3]:
        digits = ''.join(ch for ch in piece if ch.isdigit())
        if not digits:
            break
        parts.append(int(digits))
    return tuple(parts)


@register_check(check_id="aws-rds-013", service="RDS", provider="aws", finding_type=FindingType.SECURITY, description="Find outdated engine versions")
def check_outdated_engine(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag databases on EOL engine versions."""
    rds = session.client('rds', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for db in rds_only(iter_items(rds, 'describe_db_instances', 'DBInstances')):
            if excluded_by_tags(db, kwargs):
                continue
            engine = db.get('Engine', '').lower()
            version = db.get('EngineVersion', '')
            minimum = MIN_SUPPORTED_VERSION.get(engine)
            if minimum is not None and _version_tuple(version) < minimum:
                findings.append(Finding(
                    check_id="aws-rds-013", service="RDS",
                    resource_id=db['DBInstanceIdentifier'], region=region, account_id=account_id,
                    issue=f"Outdated: {engine} {version} (standard support starts at "
                          f"{'.'.join(str(n) for n in minimum)})",
                    severity=Severity.MEDIUM,
                    finding_type=FindingType.SECURITY, risk="Known CVEs unpatched / paid Extended Support",
                    arn=db['DBInstanceArn'],
                ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
