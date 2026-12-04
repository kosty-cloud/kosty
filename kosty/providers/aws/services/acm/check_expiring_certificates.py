from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3

ALL_KEY_TYPES = ['RSA_1024', 'RSA_2048', 'RSA_3072', 'RSA_4096',
                 'EC_prime256v1', 'EC_secp384r1', 'EC_secp521r1']


@register_check(
    check_id="aws-acm-001",
    service="ACM",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Find certificates expiring within 30 days, or expired and still in use",
)
def check_expiring_certificates(session: 'boto3.Session', region: str, days=30, **kwargs) -> List[Finding]:
    """Flag ACM certificates approaching expiration."""
    acm = session.client('acm', region_name=region)
    account_id = get_account_id(session)
    findings = []

    try:
        paginator = acm.get_paginator('list_certificates')
        now = datetime.now(timezone.utc)
        cutoff = now + timedelta(days=days)

        # Without Includes.keyTypes, ListCertificates returns RSA_1024/RSA_2048
        # certificates only, so ECDSA and RSA-3072/4096 expiries were missed.
        # EXPIRED certificates still attached to a load balancer / distribution
        # break HTTPS now: listed too (only when in use)
        for page in paginator.paginate(CertificateStatuses=['ISSUED', 'EXPIRED'],
                                       Includes={'keyTypes': ALL_KEY_TYPES}):
            for cert in page['CertificateSummaryList']:
                if cert.get('Status') == 'EXPIRED' and not cert.get('InUse'):
                    continue   # expired and unused: nothing breaks
                not_after = cert.get('NotAfter')
                if not not_after:
                    continue
                if not_after.tzinfo is None:
                    not_after = not_after.replace(tzinfo=timezone.utc)
                if not_after < cutoff:
                    days_left = (not_after - now).days
                    sev = Severity.CRITICAL if days_left < 7 else Severity.HIGH if days_left < 14 else Severity.MEDIUM
                    findings.append(Finding(
                        check_id="aws-acm-001", service="ACM",
                        resource_id=cert['DomainName'], region=region, account_id=account_id,
                        issue=(f"Certificate expired {-days_left} day(s) ago"
                               + (" and is still in use" if cert.get('InUse') else "") if days_left < 0
                               else f"Certificate expires in {days_left} days"),
                        severity=sev, finding_type=FindingType.SECURITY,
                        risk="Service outage when certificate expires",
                        arn=cert['CertificateArn'],
                    ))
    except Exception as _exc:
        handle_check_error(_exc)

    return findings
