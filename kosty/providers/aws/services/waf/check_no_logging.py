from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.services.waf._acls import iter_web_acls
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-waf-004",
    service="WAF",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Verify WAF logging is enabled",
)
def check_no_logging(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag ACLs with no logging destination configured."""
    account_id = get_account_id(session)
    findings = []

    try:
        for waf, scope, acl, acl_region in iter_web_acls(session, region, kwargs.get('primary_region')):
            try:
                waf.get_logging_configuration(ResourceArn=acl['ARN'])
            except waf.exceptions.WAFNonexistentItemException:
                findings.append(Finding(
                    check_id="aws-waf-004", service="WAF",
                    resource_id=acl['Name'], region=acl_region, account_id=account_id,
                    issue="WAF logging not enabled",
                    severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                    risk="No visibility into blocked or allowed requests",
                    arn=acl['ARN'],
                ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)

    return findings
