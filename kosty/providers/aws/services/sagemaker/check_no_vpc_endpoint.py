from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.services.bedrock._usage import endpoint_service_names, sagemaker_used
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-sagemaker-005", service="SageMaker", provider="aws", finding_type=FindingType.SECURITY, description="Check if VPC endpoint exists for SageMaker API")
def check_no_vpc_endpoint(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag accounts where SageMaker API calls traverse the public internet."""
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    if not sagemaker_used(session, region):
        return findings  # SageMaker unused in this region
    try:
        eps = {'VpcEndpoints': list(iter_items(ec2, 'describe_vpc_endpoints', 'VpcEndpoints', Filters=[
            {'Name': 'service-name', 'Values': endpoint_service_names(region, 'sagemaker.api')}]))}
        if not eps.get('VpcEndpoints', []):
            findings.append(Finding(
                check_id="aws-sagemaker-005", service="SageMaker",
                resource_id="sagemaker-vpc-endpoint", region=region, account_id=account_id,
                issue="No VPC endpoint for SageMaker API",
                severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                risk="API calls traverse the public internet",
            ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
