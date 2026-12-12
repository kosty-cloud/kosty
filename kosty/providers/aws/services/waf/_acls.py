"""Shared Web ACL discovery for the WAF checks.

WAFv2 has two scopes:

* ``REGIONAL`` ACLs live in each region (ALB, API Gateway, AppSync, Cognito,
  App Runner, Verified Access).
* ``CLOUDFRONT`` ACLs are global but are only reachable through the us-east-1
  endpoint. They are the most common WAF deployment, and the checks used to
  skip them entirely.

``iter_web_acls`` yields both: regional ACLs for the scanned region, and the
CloudFront ACLs once per scan (on the primary region), so they are neither
missed nor reported once per region.
"""

from typing import Any, Dict, Iterator, Optional, Tuple

from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_pages

CLOUDFRONT_REGION = 'us-east-1'

# Regional resource types a Web ACL can be associated with.
REGIONAL_RESOURCE_TYPES = (
    'APPLICATION_LOAD_BALANCER',
    'API_GATEWAY',
    'APPSYNC',
    'COGNITO_USER_POOL',
    'APP_RUNNER_SERVICE',
    'VERIFIED_ACCESS_INSTANCE',
    'ELB_PROXY',
    'AGENTCORE_GATEWAY',
)
# CLOUDFRONT-scope resource types (ListResourcesForWebACL): Amplify Hosting apps, and the apps of
# Amplify Gen 3 (AWS WAF API Reference, AssociateWebACL: "For an Amplify or ... Amplify Gen 3
# application, use CLOUDFRONT"; AMPLIFY_GEN_3 is sent whatever the botocore model lists: the
# client does not check enum values). Distributions and their tenants are read from CloudFront.
CLOUDFRONT_RESOURCE_TYPES = ('AMPLIFY', 'AMPLIFY_GEN_3')


def _scopes_for(session: Any, region: str, primary_region: Optional[str]):
    yield session.client('wafv2', region_name=region), 'REGIONAL', region
    if region == (primary_region or region):
        yield session.client('wafv2', region_name=CLOUDFRONT_REGION), 'CLOUDFRONT', CLOUDFRONT_REGION


def iter_web_acls(session: Any, region: str,
                  primary_region: Optional[str] = None) -> Iterator[Tuple[Any, str, Dict[str, Any], str]]:
    """Yield ``(waf_client, scope, acl_summary, report_region)`` for every Web ACL.

    Each scope is listed independently: a failure on one (e.g. no access to the
    CloudFront scope) is recorded through handle_check_error and the other scope
    is still scanned.
    """
    for waf, scope, report_region in _scopes_for(session, region, primary_region):
        try:
            for page in iter_pages(waf, 'list_web_acls', token_out='NextMarker', Scope=scope):
                for acl in page.get('WebACLs', []) or []:
                    yield waf, scope, acl, report_region
        except Exception as exc:
            handle_check_error(exc)


def cloudfront_web_acl_ids(session: Any) -> Optional[set]:
    """Return the WebACLId of every CloudFront distribution, or None on failure."""
    try:
        cloudfront = session.client('cloudfront')
        ids = set()
        for page in cloudfront.get_paginator('list_distributions').paginate():
            for dist in (page.get('DistributionList') or {}).get('Items', []) or []:
                if dist.get('WebACLId'):
                    ids.add(dist['WebACLId'])
        return ids
    except Exception as exc:
        handle_check_error(exc)
        return None


def distribution_tenant_uses(session: Any, web_acl_arn: str) -> bool:
    """True when a CloudFront distribution tenant uses *web_acl_arn* (its Customizations.WebAcl
    overrides the multi-tenant distribution's ACL: CloudFront Developer Guide, "Distribution
    tenant customizations"), read with ListDistributionTenantsByCustomization. Errors are raised
    to the caller (the association is then unknown)."""
    cloudfront = session.client('cloudfront')
    for page in iter_pages(cloudfront, 'list_distribution_tenants_by_customization', WebACLArn=web_acl_arn):
        for tenant in page.get('DistributionTenantList') or []:
            # a tenant whose WebAcl customization is "disable" runs without any ACL (review of lot 188)
            action = ((tenant.get('Customizations') or {}).get('WebAcl') or {}).get('Action')
            if action != 'disable':
                return True
    return False


def iter_rules(web_acl: Dict[str, Any]) -> Iterator[Dict[str, Any]]:
    """Yield every rule of a Web ACL, including Firewall Manager rule groups.

    Rule groups pushed by AWS Firewall Manager live in
    PreProcess/PostProcessFirewallManagerRuleGroups with a
    ``FirewallManagerStatement``; they are yielded in the same shape as
    ordinary rules (``{'Statement': ..., 'OverrideAction': ...}``) so the
    checks see managed groups applied centrally.
    """
    for rule in web_acl.get('Rules', []) or []:
        yield rule
    for key in ('PreProcessFirewallManagerRuleGroups', 'PostProcessFirewallManagerRuleGroups'):
        for group in web_acl.get(key, []) or []:
            yield {
                'Name': group.get('Name'),
                'Statement': group.get('FirewallManagerStatement', {}) or {},
                'OverrideAction': group.get('OverrideAction', {}) or {},
            }


def managed_group_names(web_acl: Dict[str, Any]) -> set:
    """Names of the AWS managed rule groups used by the ACL (incl. FMS groups)."""
    names = set()
    for rule in iter_rules(web_acl):
        mgr = (rule.get('Statement') or {}).get('ManagedRuleGroupStatement') or {}
        if mgr.get('VendorName', 'AWS') == 'AWS' and mgr.get('Name'):
            names.add(mgr['Name'])
    return names


def references_custom_rule_group(web_acl: Dict[str, Any]) -> bool:
    """True when the ACL uses a customer rule group whose content is not inspected."""
    return any('RuleGroupReferenceStatement' in (rule.get('Statement') or {})
               for rule in iter_rules(web_acl))
