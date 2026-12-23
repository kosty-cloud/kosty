from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-opensearch-001",
    service="OpenSearch",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Find OpenSearch domains without encryption at rest",
)
def check_no_encryption(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag OpenSearch (and legacy Elasticsearch) domains not encrypted at rest.

    A domain with ``EncryptionAtRestOptions`` disabled stores its indexed data
    unencrypted — readable if the storage layer is compromised, and it cannot be
    enabled in place (the domain must be recreated). FSBP Opensearch.1 / ES.1.
    """
    os_client = session.client('opensearch', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        names = [d['DomainName'] for d in os_client.list_domain_names().get('DomainNames', [])]
        for start in range(0, len(names), 5):  # DescribeDomains takes up to 5
            batch = names[start:start + 5]
            for domain in os_client.describe_domains(DomainNames=batch).get('DomainStatusList', []):
                try:
                    if domain.get('EncryptionAtRestOptions', {}).get('Enabled'):
                        continue
                    findings.append(Finding(
                        check_id="aws-opensearch-001", service="OpenSearch",
                        resource_id=domain['DomainName'], region=region, account_id=account_id,
                        issue="OpenSearch domain not encrypted at rest",
                        severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                        risk="Indexed data is readable if the storage layer is compromised; "
                             "encryption at rest cannot be enabled in place",
                        arn=domain.get('ARN', ''),
                    ))
                except Exception as _exc:
                    handle_check_error(_exc)
                    continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
