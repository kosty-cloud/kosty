from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.services.elasticache._clusters import standalone_clusters
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-elasticache-002",
    service="ElastiCache",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Find Redis, Valkey and Memcached clusters without encryption in transit",
)
def check_no_encryption_in_transit(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag replication groups transmitting data in plaintext."""
    ec = session.client('elasticache', region_name=region)
    account_id = get_account_id(session)
    findings = []

    try:
        paginator = ec.get_paginator('describe_replication_groups')
        for page in paginator.paginate():
            for rg in page['ReplicationGroups']:
                enabled = rg.get('TransitEncryptionEnabled', False)
                # 'preferred' accepts both TLS and plaintext clients.
                preferred = enabled and rg.get('TransitEncryptionMode') == 'preferred'
                if not enabled or preferred:
                    findings.append(Finding(
                        check_id="aws-elasticache-002", service="ElastiCache",
                        resource_id=rg['ReplicationGroupId'], region=region, account_id=account_id,
                        issue=("Encryption in transit in 'preferred' mode (plaintext still accepted)"
                               if preferred else "Encryption in transit not enabled"),
                        severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                        risk="Data between app and cache transmitted in plaintext",
                        arn=rg.get('ARN', ''),
                    ))
        # Standalone clusters (incl. Memcached, which supports TLS since 1.6.12).
        for cluster in standalone_clusters(ec):
            enabled = cluster.get('TransitEncryptionEnabled', False)
            preferred = enabled and cluster.get('TransitEncryptionMode') == 'preferred'
            if not enabled or preferred:
                findings.append(Finding(
                    check_id="aws-elasticache-002", service="ElastiCache",
                    resource_id=cluster['CacheClusterId'], region=region, account_id=account_id,
                    issue=("Encryption in transit in 'preferred' mode (plaintext still accepted)"
                           if preferred else "Encryption in transit not enabled"),
                    severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                    risk="Data between app and cache transmitted in plaintext",
                    arn=cluster.get('ARN', ''),
                ))
    except Exception as _exc:
        handle_check_error(_exc)

    return findings
