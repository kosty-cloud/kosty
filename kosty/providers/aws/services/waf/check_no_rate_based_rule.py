from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.services.waf._acls import iter_rules, iter_web_acls, references_custom_rule_group
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-waf-003",
    service="WAF",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Check for rate-based rules (DDoS/brute-force protection)",
)
def check_no_rate_based_rule(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag ACLs without any rate limiting — exposed to volumetric attacks."""
    account_id = get_account_id(session)
    findings = []

    try:
        for waf, scope, acl, acl_region in iter_web_acls(session, region, kwargs.get('primary_region')):
            try:
                detail = waf.get_web_acl(Name=acl['Name'], Scope=scope, Id=acl['Id'])
                web_acl = detail['WebACL']
                has_rate = any('RateBasedStatement' in (r.get('Statement') or {}) for r in iter_rules(web_acl))
                # A customer rule group may hold the rate rule; its content is
                # not inspected, so do not report the ACL on a guess.
                if not has_rate and not references_custom_rule_group(web_acl):
                    findings.append(Finding(
                        check_id="aws-waf-003", service="WAF",
                        resource_id=acl['Name'], region=acl_region, account_id=account_id,
                        issue="No rate-based rule — DDoS/brute-force exposure",
                        severity=Severity.CRITICAL, finding_type=FindingType.SECURITY,
                        risk="No automated throttling against volumetric attacks",
                        arn=acl['ARN'],
                    ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)

    return findings
