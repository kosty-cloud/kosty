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
)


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
