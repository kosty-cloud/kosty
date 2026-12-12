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
                logged = _logging_configured(waf, acl['ARN'])
            except Exception as _exc:
                handle_check_error(_exc)   # unknown: not reported on a guess
                continue
            if not logged:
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

    return findings


# Logging configurations of a web ACL other than the customer's own: managed by Amazon Security Lake,
# or by a CloudWatch telemetry rule. GetLoggingConfiguration returns the CUSTOMER one unless LogScope
# names another (AWS WAF API Reference, GetLoggingConfiguration: "Default: CUSTOMER"), so an ACL
# logged only through them was "WAF logging not enabled" (lot 188).
MANAGED_LOG_SCOPES = ('SECURITY_LAKE', 'CLOUDWATCH_TELEMETRY_RULE_MANAGED')


def _logging_configured(waf, arn) -> bool:
    """True when any logging configuration covers the web ACL *arn*: the customer's own, else one
    managed for it. Another error than "none" is raised (the answer is then unknown)."""
    for scope in (None, *MANAGED_LOG_SCOPES):
        try:
            waf.get_logging_configuration(ResourceArn=arn, **({'LogScope': scope} if scope else {}))
            return True
        except waf.exceptions.WAFNonexistentItemException:
            continue
        except waf.exceptions.WAFInvalidParameterException:
            if scope is None:
                raise
            continue   # a scope this region / partition does not offer: no such configuration (review of lot 188)
    return False
