from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.services.sagemaker._endpoints import endpoint_instance_types, is_gpu_instance
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-sagemaker-008", service="SageMaker", provider="aws", finding_type=FindingType.COST, description="Find GPU endpoints not using Inference Components")
def check_no_inference_components(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag endpoints wasting GPU capacity — IC allows multi-model packing."""
    sm = session.client('sagemaker', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        pages = sm.get_paginator('list_endpoints').paginate(StatusEquals='InService')
        for ep in (ep for page in pages for ep in page.get('Endpoints', [])):
            try:
                detail = sm.describe_endpoint(EndpointName=ep['EndpointName'])
                gpu_types = [t for t in endpoint_instance_types(sm, detail) if is_gpu_instance(t)]
                if not gpu_types:
                    continue
                ics = sm.list_inference_components(EndpointNameEquals=ep['EndpointName'])
                if not ics.get('InferenceComponents', []):
                    findings.append(Finding(
                        check_id="aws-sagemaker-008", service="SageMaker",
                        resource_id=ep['EndpointName'], region=region, account_id=account_id,
                        issue=f"GPU endpoint ({', '.join(gpu_types)}) without Inference Components",
                        severity=Severity.MEDIUM, finding_type=FindingType.COST,
                        risk="Up to 80% savings by packing multiple models per GPU",
                        arn=ep.get('EndpointArn', ''),
                    ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
