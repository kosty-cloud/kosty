from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.services.bedrock._usage import bedrock_used
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-bedrock-008", service="Bedrock", provider="aws", finding_type=FindingType.COST, description="Check if Application Inference Profiles are configured")
def check_no_inference_profiles(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag accounts with no cost attribution mechanism for GenAI spend."""
    bedrock = session.client('bedrock', region_name=region)
    account_id = get_account_id(session)
    findings = []
    if not bedrock_used(session, region):
        return findings  # Bedrock unused in this region: no spend to attribute
    try:
        # Without typeEquals the built-in cross-region profiles (us.anthropic...)
        # are listed too, so the list was never empty.
        profiles = bedrock.list_inference_profiles(typeEquals='APPLICATION', maxResults=1)
        if not profiles.get('inferenceProfileSummaries', []):
            findings.append(Finding(
                check_id="aws-bedrock-008", service="Bedrock",
                resource_id="inference-profiles", region=region, account_id=account_id,
                issue="No Application Inference Profiles configured",
                severity=Severity.LOW, finding_type=FindingType.COST,
                risk="Cannot attribute token spend per team or project",
            ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
