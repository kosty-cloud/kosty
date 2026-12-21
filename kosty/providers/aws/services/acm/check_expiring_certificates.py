from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import error_code, handle_check_error
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3

ALL_KEY_TYPES = ['RSA_1024', 'RSA_2048', 'RSA_3072', 'RSA_4096',
                 'EC_prime256v1', 'EC_secp384r1', 'EC_secp521r1']
# ListCertificates leaves out ACME-origin certificates unless CertificateKeyPairOrigins names
# them, and lists Amazon N2 certificates only when RootHierarchyTypes asks for them, and then
# only them (ACM API Reference, ListCertificates): two listings (lot 188).
ALL_ORIGINS = ['AWS_MANAGED', 'ACME', 'CUSTOMER_PROVIDED']
# Answers of a ListCertificates that does not take CertificateKeyPairOrigins / RootHierarchyTypes
# (ACM API Reference: ValidationException, InvalidArgsException).
_FILTER_REFUSED = frozenset({'ValidationException', 'InvalidArgsException'})
N2_ROOTS = ['N2_AMAZON_MANAGED', 'N2_SFG2_AMAZON_MANAGED']


def _listings(acm):
    """The extra ListCertificates parameters of each listing: every origin, then the N2
    certificates; one plain listing when the client's model has neither filter (botocore 1.43.1
    does not: it would refuse them), as in 3.13.0."""
    try:
        members = acm.meta.service_model.operation_model('ListCertificates').input_shape.members
    except Exception:   # noqa: BLE001 - not a botocore client (a test double): as 3.13.0
        members = ()
    if 'CertificateKeyPairOrigins' not in members or 'RootHierarchyTypes' not in members:
        return [{}]
    return [{'CertificateKeyPairOrigins': ALL_ORIGINS},
            {'CertificateKeyPairOrigins': ALL_ORIGINS, 'RootHierarchyTypes': N2_ROOTS}]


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

    now = datetime.now(timezone.utc)
    cutoff = now + timedelta(days=days)
    seen = set()   # a certificate both listings return is reported once
    listings = _listings(acm)
    while listings:
        extra = listings.pop(0)
        try:
            paginator = acm.get_paginator('list_certificates')
            # Without Includes.keyTypes, ListCertificates returns RSA_1024/RSA_2048
            # certificates only, so ECDSA and RSA-3072/4096 expiries were missed.
            # EXPIRED certificates still attached to a load balancer / distribution
            # break HTTPS now: listed too (only when in use)
            for page in paginator.paginate(CertificateStatuses=['ISSUED', 'EXPIRED'],
                                           Includes={'keyTypes': ALL_KEY_TYPES}, **extra):
                for cert in page['CertificateSummaryList']:
                    if cert['CertificateArn'] in seen:
                        continue
                    seen.add(cert['CertificateArn'])
                    finding = _finding(cert, now, cutoff, region, account_id)
                    if finding:
                        findings.append(finding)
        except Exception as _exc:
            if extra and error_code(_exc) in _FILTER_REFUSED:
                # ACM here does not take the filter (review of lot 188): the plain listing of
                # 3.13.0 instead of the one with every origin, and no N2 listing
                if 'RootHierarchyTypes' not in extra:
                    listings = [{}]
                continue
            handle_check_error(_exc)   # one listing refused: the other's certificates still count

    return findings


def _finding(cert, now, cutoff, region, account_id):
    """The acm-001 finding of one listed certificate, or None."""
    if cert.get('Status') == 'EXPIRED' and not cert.get('InUse'):
        return None   # expired and unused: nothing breaks
    not_after = cert.get('NotAfter')
    if not not_after:
        return None
    if not_after.tzinfo is None:
        not_after = not_after.replace(tzinfo=timezone.utc)
    if not_after >= cutoff:
        return None
    days_left = (not_after - now).days
    sev = Severity.CRITICAL if days_left < 7 else Severity.HIGH if days_left < 14 else Severity.MEDIUM
    return Finding(
        check_id="aws-acm-001", service="ACM",
        resource_id=cert['DomainName'], region=region, account_id=account_id,
        issue=(f"Certificate expired {-days_left} day(s) ago"
               + (" and is still in use" if cert.get('InUse') else "") if days_left < 0
               else f"Certificate expires in {days_left} days"),
        severity=sev, finding_type=FindingType.SECURITY,
        risk="Service outage when certificate expires",
        arn=cert['CertificateArn'],
    )
