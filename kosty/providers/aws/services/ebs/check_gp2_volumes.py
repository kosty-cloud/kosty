from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.services._pricing import EBS_GB_MONTHLY_BY_TYPE, gp2_to_gp3_monthly_saving
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-ebs-002", service="EBS", provider="aws", finding_type=FindingType.COST, description="Find gp2 volumes (should be gp3)")
def check_gp2_volumes(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag gp2 volumes — gp3 is 20% cheaper with same baseline performance."""
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for vol in iter_items(ec2, 'describe_volumes', 'Volumes', Filters=[{'Name': 'volume-type', 'Values': ['gp2']}]):
            if excluded_by_tags(vol, kwargs):
                continue
            # Above 1 TB (and from 334 GiB for throughput), matching gp2's
            # baseline on gp3 costs extra: the text follows the computed saving.
            saving = gp2_to_gp3_monthly_saving(vol['Size'])
            gp2_cost = vol['Size'] * EBS_GB_MONTHLY_BY_TYPE['gp2']
            percent = f"{saving / gp2_cost * 100:.0f}" if gp2_cost else "0"
            findings.append(Finding(
                check_id="aws-ebs-002", service="EBS",
                resource_id=vol['VolumeId'], region=region, account_id=account_id,
                issue=f"gp2 volume ({vol['Size']}GB) — migrate to gp3",
                severity=Severity.MEDIUM, finding_type=FindingType.COST,
                risk=f"~${saving:.2f}/mo ({percent}%) cheaper as gp3 with the same baseline performance",
                monthly_savings=saving,
            ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
