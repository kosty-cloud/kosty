from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-sns-001",
    service="SNS",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Find SNS topics without server-side encryption",
)
def check_no_encryption(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag topics without KMS encryption configured."""
    sns = session.client('sns', region_name=region)
    account_id = get_account_id(session)
    findings = []

    try:
        for topic in iter_items(sns, 'list_topics', 'Topics'):
            try:
                attrs = sns.get_topic_attributes(TopicArn=topic['TopicArn'])['Attributes']
                if not attrs.get('KmsMasterKeyId', ''):
                    findings.append(Finding(
                        check_id="aws-sns-001", service="SNS",
                        resource_id=topic['TopicArn'].split(':')[-1],
                        region=region, account_id=account_id,
                        issue="SNS topic not encrypted",
                        severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                        risk="Messages at rest are not protected",
                        arn=topic['TopicArn'],
                    ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)

    return findings
