from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.services.waf._acls import iter_web_acls
from typing import List


@register_check(
    check_id="aws-waf-002",
    service="WAF",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Verify presence of AWS Managed Rules (CRS, IP Rep, SQLi, Known Bad Inputs)",
)
def check_missing_managed_rules(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag ACLs missing critical managed rule groups."""
    account_id = get_account_id(session)
    findings = []

    required = {
        'AWSManagedRulesCommonRuleSet': 'Core Rule Set',
        'AWSManagedRulesAmazonIpReputationList': 'IP Reputation',
        'AWSManagedRulesSQLiRuleSet': 'SQLi Rule Set',
        'AWSManagedRulesKnownBadInputsRuleSet': 'Known Bad Inputs',
    }

    try:
        for waf, scope, acl, acl_region in iter_web_acls(session, region, kwargs.get('primary_region')):
            try:
                detail = waf.get_web_acl(Name=acl['Name'], Scope=scope, Id=acl['Id'])
                rules = detail['WebACL'].get('Rules', [])
                present = set()
                for rule in rules:
                    mgr = rule.get('Statement', {}).get('ManagedRuleGroupStatement', {})
                    if mgr.get('VendorName') == 'AWS':
                        present.add(mgr.get('Name'))

                for group, label in required.items():
                    if group not in present:
                        findings.append(Finding(
                            check_id="aws-waf-002", service="WAF",
                            resource_id=acl['Name'], region=acl_region, account_id=account_id,
                            issue=f"Missing AWS Managed Rule: {label}",
                            severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                            risk=f"No protection from {label} attack vectors",
                            arn=acl['ARN'],
                        ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)

    return findings
