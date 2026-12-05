from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.services.sagemaker._endpoints import (endpoint_config_variants, is_gpu_instance,
                                                               variant_instance_types)
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-sagemaker-008", service="SageMaker", provider="aws", finding_type=FindingType.COST, description="Find GPU endpoints not using Inference Components")
def check_no_inference_components(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag endpoints wasting GPU capacity — IC allows multi-model packing."""
    sm = session.client('sagemaker', region_name=region)
    account_id = get_account_id(session)
    findings = []
    multi_model = {}   # model name -> serves several models (DescribeModel once per model)
    try:
        pages = sm.get_paginator('list_endpoints').paginate(StatusEquals='InService')
        for ep in (ep for page in pages for ep in page.get('Endpoints', [])):
            try:
                detail = sm.describe_endpoint(EndpointName=ep['EndpointName'])
                gpu_variants = [v for v in endpoint_config_variants(sm, detail) or []
                                if any(is_gpu_instance(t) for t in variant_instance_types(v))]
                if not gpu_variants:
                    continue
                gpu_types = list(dict.fromkeys(t for v in gpu_variants for t in variant_instance_types(v)
                                               if is_gpu_instance(t)))
                ics = sm.list_inference_components(EndpointNameEquals=ep['EndpointName'])
                if ics.get('InferenceComponents', []):
                    continue
                # A multi-model endpoint (container Mode MultiModel) already
                # serves several models from each GPU instance: read only for
                # an endpoint that would be flagged.
                if all(_multi_model(sm, v.get('ModelName'), multi_model) for v in gpu_variants):
                    continue
                findings.append(Finding(
                    check_id="aws-sagemaker-008", service="SageMaker",
                    resource_id=ep['EndpointName'], region=region, account_id=account_id,
                    issue=f"GPU endpoint ({', '.join(gpu_types)}) without Inference Components",
                    severity=Severity.MEDIUM, finding_type=FindingType.COST,
                    # AWS What's New, 2023-11-29 ("Amazon SageMaker adds new
                    # inference capabilities to help reduce foundation model
                    # deployment costs and latency") and AWS ML blog "Reduce model
                    # deployment costs by 50% on average using the latest features
                    # of Amazon SageMaker" (https://aws.amazon.com/blogs/machine-learning/
                    # reduce-model-deployment-costs-by-50-on-average-using-sagemakers-latest-features/)
                    risk=("One model per GPU instance: Inference Components pack several models on one"
                          " instance, which AWS says reduces deployment costs by 50% on average"),
                    arn=ep.get('EndpointArn', ''),
                ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def _multi_model(sm, model_name, cache) -> bool:
    """True when the model's container (PrimaryContainer, or one of Containers)
    is in Mode MultiModel: a multi-model endpoint ("Multi-model endpoints",
    SageMaker developer guide), whose models already share the instance. A
    model that cannot be read counts as single-model (the endpoint is flagged,
    as before) and the error is recorded."""
    if not model_name:
        return False
    if model_name not in cache:
        try:
            model = sm.describe_model(ModelName=model_name)
            containers = [model.get('PrimaryContainer') or {}] + (model.get('Containers') or [])
            cache[model_name] = any(c.get('Mode') == 'MultiModel' for c in containers)
        except Exception as _exc:
            handle_check_error(_exc)
            cache[model_name] = False
    return cache[model_name]
