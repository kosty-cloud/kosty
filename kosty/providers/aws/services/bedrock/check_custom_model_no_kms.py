from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-bedrock-006", service="Bedrock", provider="aws", finding_type=FindingType.SECURITY, description="Check if custom models are encrypted with customer-managed KMS")
def check_custom_model_no_kms(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag custom models relying on AWS-managed encryption only."""
    from kosty.providers.aws.services.bedrock._usage import bedrock_used
    if not bedrock_used(session, region):
        return []   # no custom model, no invocation (or no Bedrock in this region)
    bedrock = session.client('bedrock', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        models = (m for page in bedrock.get_paginator('list_custom_models').paginate()
                  for m in page.get('modelSummaries', []))
        for model in models:
            try:
                detail = bedrock.get_custom_model(modelIdentifier=model['modelName'])
                # GetCustomModel returns the key as modelKmsKeyArn.
                if not detail.get('modelKmsKeyArn'):
                    findings.append(Finding(
                        check_id="aws-bedrock-006", service="Bedrock",
                        resource_id=model['modelName'], region=region, account_id=account_id,
                        issue="Custom model not encrypted with customer-managed KMS",
                        severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                        risk="Less control over key lifecycle", arn=model.get('modelArn', ''),
                    ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
