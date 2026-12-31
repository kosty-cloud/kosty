from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-inspector-001",
    service="Inspector",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Verify Amazon Inspector (v2) is enabled",
)
def check_not_enabled(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag regions where Amazon Inspector v2 is not enabled for the account.

    Inspector v2 reports an account-level activation state per region via
    inspector2:BatchGetAccountStatus. ENABLED (and the transient ENABLING,
    activation in progress) counts as covered; DISABLED, SUSPENDED and the
    transitional DISABLING/SUSPENDING states, or no account row at all, mean no
    continuous vulnerability scanning is running there and raise one HIGH finding
    per region. ENABLING is excluded so a scan run mid-activation does not emit a
    transient false positive that self-resolves on the next run.
    """
    insp = session.client('inspector2', region_name=region)
    account_id = get_account_id(session)
    findings = []

    risk = ("No automated vulnerability scanning of EC2 instances, container images "
            "or Lambda functions — known CVEs and exploitable packages go undetected")

    try:
        resp = insp.batch_get_account_status(accountIds=[account_id])
        accounts = resp.get('accounts', [])
        if not accounts:
            findings.append(Finding(
                check_id="aws-inspector-001", service="Inspector",
                resource_id="inspector2", region=region, account_id=account_id,
                issue="Amazon Inspector not enabled in this region",
                severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                risk=risk,
            ))
        else:
            for acct in accounts:
                status = acct.get('state', {}).get('status', '')
                if status not in ('ENABLED', 'ENABLING'):
                    findings.append(Finding(
                        check_id="aws-inspector-001", service="Inspector",
                        resource_id=acct.get('accountId', 'inspector2'),
                        region=region, account_id=account_id,
                        issue=f"Amazon Inspector is not enabled (status: {status or 'unknown'})",
                        severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                        risk=risk,
                    ))
    except Exception as _exc:
        handle_check_error(_exc)

    return findings
