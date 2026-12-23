from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-ecr-001",
    service="ECR",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Find ECR repositories without scan-on-push",
)
def check_image_scanning(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag ECR repositories that do not scan images on push.

    Without scan-on-push, images are not checked for known CVEs when pushed, so
    vulnerable images reach the registry unnoticed. FSBP ECR.1.
    """
    ecr = session.client('ecr', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for repo in iter_items(ecr, 'describe_repositories', 'repositories'):
            try:
                if (repo.get('imageScanningConfiguration') or {}).get('scanOnPush'):
                    continue
                findings.append(Finding(
                    check_id="aws-ecr-001", service="ECR",
                    resource_id=repo['repositoryName'], region=region, account_id=account_id,
                    issue="Image scanning on push not enabled",
                    severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                    risk="Images are not scanned for known CVEs when pushed",
                    arn=repo.get('repositoryArn', ''),
                ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
