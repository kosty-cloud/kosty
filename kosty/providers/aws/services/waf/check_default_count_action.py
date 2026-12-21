from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.services.waf._acls import iter_rules, iter_web_acls
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-waf-005",
    service="WAF",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Ensure critical managed rules are not set to Count (or Allow) mode",
)
def check_default_count_action(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag ACLs where critical rule groups log but don't block."""
    account_id = get_account_id(session)
    findings = []

    critical_groups = ['AWSManagedRulesCommonRuleSet', 'AWSManagedRulesSQLiRuleSet', 'AWSManagedRulesKnownBadInputsRuleSet']

    try:
        for waf, scope, acl, acl_region in iter_web_acls(session, region, kwargs.get('primary_region')):
            try:
                detail = waf.get_web_acl(Name=acl['Name'], Scope=scope, Id=acl['Id'])
                for rule in iter_rules(detail['WebACL']):
                    mgr = (rule.get('Statement') or {}).get('ManagedRuleGroupStatement') or {}
                    if mgr.get('Name') in critical_groups:
                        action = rule.get('OverrideAction', {}) or {}
                        # Count can be set on the whole group (OverrideAction)
                        # or rule by rule (RuleActionOverrides / ExcludedRules).
                        overrides = mgr.get('RuleActionOverrides', []) or []
                        counted = [o.get('Name') for o in overrides if 'Count' in (o.get('ActionToUse') or {})]
                        counted += [r.get('Name') for r in mgr.get('ExcludedRules', []) or []]
                        # A rule overridden to Allow lets the requests it matches through, worse than
                        # Count, which still lets the other rules block them (lot 188).
                        allowed = [o.get('Name') for o in overrides if 'Allow' in (o.get('ActionToUse') or {})]
                        whole_group = 'Count' in action or 'count' in action
                        if whole_group or counted or allowed:
                            if whole_group:
                                what = 'set to Count instead of Block'
                            elif not allowed:
                                what = f"has {len(counted)} rule(s) overridden to Count"
                            elif not counted:
                                what = f"has {len(allowed)} rule(s) overridden to Allow"
                            else:
                                what = f"has {len(counted)} rule(s) overridden to Count and {len(allowed)} to Allow"
                            findings.append(Finding(
                                check_id="aws-waf-005", service="WAF",
                                resource_id=acl['Name'], region=acl_region, account_id=account_id,
                                issue=f'Rule group "{mgr["Name"]}" {what}',
                                severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                                risk=("Attacks the rules match are let through, not blocked" if allowed and not whole_group
                                      else "Attacks logged but not blocked — false sense of security"),
                                arn=acl['ARN'],
                            ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)

    return findings
