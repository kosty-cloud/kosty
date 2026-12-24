from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3

# GuardDuty feature name -> label, for the plans that apply to nearly every
# account (S3 and EC2 are near-universal). Workload-specific plans (EKS, RDS,
# Lambda, runtime agents) are deliberately left out to avoid false positives in
# accounts that do not run those workloads.
_RECOMMENDED = (
    ('S3_DATA_EVENTS', 'S3 Protection'),
    ('EBS_MALWARE_PROTECTION', 'Malware Protection (EC2)'),
)


@register_check(
    check_id="aws-guardduty-002",
    service="GuardDuty",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Find GuardDuty detectors with recommended protection plans disabled",
)
def check_protection_plans(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag an active detector with a broadly-recommended protection plan off.

    Among S3 Protection and Malware Protection for EC2 — both apply to almost
    every account — report any that are explicitly DISABLED, one finding per
    detector listing the gaps. A plan absent from the detector's feature list is
    not flagged (unsupported or unknown, not a gap). Advisory (LOW).
    """
    gd = session.client('guardduty', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for did in iter_items(gd, 'list_detectors', 'DetectorIds'):
            try:
                det = gd.get_detector(DetectorId=did)
                if det.get('Status') != 'ENABLED':
                    continue  # guardduty-001 already reports a disabled detector
                status = {f.get('Name'): f.get('Status') for f in det.get('Features', [])}
                off = [label for name, label in _RECOMMENDED if status.get(name) == 'DISABLED']
                if not off:
                    continue
                findings.append(Finding(
                    check_id="aws-guardduty-002", service="GuardDuty",
                    resource_id=did, region=region, account_id=account_id,
                    issue=f"GuardDuty protection plans disabled: {', '.join(off)}",
                    severity=Severity.LOW, finding_type=FindingType.SECURITY,
                    risk="Reduced threat detection coverage for these resource types",
                ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
