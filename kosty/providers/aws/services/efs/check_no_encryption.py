from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-efs-001",
    service="EFS",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Find EFS file systems without encryption at rest",
)
def check_no_encryption(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag Elastic File Systems not encrypted at rest.

    File data on an unencrypted EFS is readable if the storage layer is
    compromised, and encryption cannot be enabled after the file system is
    created (it must be recreated). CIS 2.4.1, FSBP EFS.1.
    """
    efs = session.client('efs', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for page in efs.get_paginator('describe_file_systems').paginate():
            for fs in page['FileSystems']:
                try:
                    if fs.get('Encrypted'):
                        continue
                    findings.append(Finding(
                        check_id="aws-efs-001", service="EFS",
                        resource_id=fs.get('Name') or fs['FileSystemId'],
                        region=region, account_id=account_id,
                        issue="EFS file system not encrypted at rest",
                        severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                        risk="File data is readable if the storage layer is compromised; "
                             "encryption cannot be enabled after creation",
                        arn=fs.get('FileSystemArn', ''),
                    ))
                except Exception as _exc:
                    handle_check_error(_exc)
                    continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
