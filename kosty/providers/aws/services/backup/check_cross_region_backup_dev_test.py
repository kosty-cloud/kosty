from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.services._naming import looks_non_production
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-backup-002", service="Backup", provider="aws", finding_type=FindingType.COST, description="Find cross-region backup for dev/test environments")
def check_cross_region_backup_dev_test(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag cross-region backup plans on non-production resources."""
    backup = session.client('backup', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        plans = list(iter_items(backup, 'list_backup_plans', 'BackupPlansList'))
        for plan in plans:
            plan_name = plan.get('BackupPlanName', '').lower()
            is_dev = looks_non_production(plan_name)
            if not is_dev:
                continue
            try:
                detail = backup.get_backup_plan(BackupPlanId=plan['BackupPlanId'])
                rules = detail.get('BackupPlan', {}).get('Rules', [])
                for rule in rules:
                    # Only copies to a vault in *another* region are cross-region.
                    destinations = [c.get('DestinationBackupVaultArn', '') for c in rule.get('CopyActions', [])]
                    if any(_arn_region(arn) not in ('', region) for arn in destinations):
                        findings.append(Finding(
                            check_id="aws-backup-002", service="Backup",
                            resource_id=plan.get('BackupPlanName', ''),
                            region=region, account_id=account_id,
                            issue="Cross-region backup on dev/test environment",
                            severity=Severity.MEDIUM, finding_type=FindingType.COST,
                            risk="Unnecessary replication cost for non-production data",
                        ))
                        break
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def _arn_region(arn: str) -> str:
    """Region field of an ARN (arn:partition:service:region:account:...)."""
    parts = str(arn).split(':')
    return parts[3] if len(parts) > 3 else ''
