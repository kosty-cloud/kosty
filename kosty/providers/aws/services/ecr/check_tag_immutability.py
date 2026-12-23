from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-ecr-002",
    service="ECR",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Find ECR repositories with mutable image tags",
)
def check_tag_immutability(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag ECR repositories whose image tags are mutable.

    With MUTABLE tags an existing tag can be overwritten to point at a different
    image, so a tag pulled in a deployment is not guaranteed to be the reviewed
    image (a supply-chain risk). FSBP ECR.2.
    """
    ecr = session.client('ecr', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for repo in iter_items(ecr, 'describe_repositories', 'repositories'):
            try:
                if repo.get('imageTagMutability') == 'IMMUTABLE':
                    continue
                findings.append(Finding(
                    check_id="aws-ecr-002", service="ECR",
                    resource_id=repo['repositoryName'], region=region, account_id=account_id,
                    issue="Image tags are mutable (can be overwritten)",
                    severity=Severity.LOW, finding_type=FindingType.SECURITY,
                    risk="A tag can be repointed to a different image; a pulled tag may not be the reviewed one",
                    arn=repo.get('repositoryArn', ''),
                ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
