from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import error_code, handle_check_error, is_permission_error
from kosty.providers.aws.services.waf._acls import (REGIONAL_RESOURCE_TYPES, cloudfront_web_acl_ids,
                                                    iter_web_acls)
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-waf-001",
    service="WAF",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Find Web ACLs not associated with any resource",
)
def check_unassociated_acls(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag WAF ACLs that protect nothing."""
    account_id = get_account_id(session)
    findings = []
    cf_state = {}

    try:
        for waf, scope, acl, acl_region in iter_web_acls(session, region, kwargs.get('primary_region')):
            try:
                associated = _is_associated(session, waf, scope, acl, cf_state)
                if associated is False:
                    findings.append(Finding(
                        check_id="aws-waf-001", service="WAF",
                        resource_id=acl['Name'], region=acl_region, account_id=account_id,
                        issue="Web ACL not associated with any resource",
                        severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                        risk="WAF rules have no effect if not attached",
                        arn=acl['ARN'],
                    ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)

    return findings


# Answers meaning "this resource type is not available here", not a failure.
UNSUPPORTED_TYPE_ERRORS = {'WAFInvalidParameterException', 'WAFInvalidOperationException',
                           'ValidationException', 'InvalidParameterException'}


def _is_associated(session, waf, scope, acl, cf_state):
    """True/False when known, None when association could not be determined.

    CLOUDFRONT-scope ACLs are attached on the distribution side, so they are
    matched against the WebACLId of every distribution. REGIONAL ACLs are
    checked against every regional resource type (ALB, API Gateway, AppSync,
    Cognito, App Runner, Verified Access); a resource type the region does not
    support is skipped, but an unexpected error makes the answer unknown so
    the ACL is not reported on a guess.
    """
    if scope == 'CLOUDFRONT':
        if 'ids' not in cf_state:
            cf_state['ids'] = cloudfront_web_acl_ids(session)
        ids = cf_state['ids']
        if ids is not None and (acl['ARN'] in ids or acl.get('Id') in ids):
            return True
        try:  # Amplify Hosting apps attach CLOUDFRONT-scope ACLs too
            if waf.list_resources_for_web_acl(WebACLArn=acl['ARN'], ResourceType='AMPLIFY').get('ResourceArns'):
                return True
        except Exception as exc:
            if is_permission_error(exc):
                raise
            if error_code(exc) not in UNSUPPORTED_TYPE_ERRORS:
                return None   # unknown (as for the regional types): not reported on a guess
        return None if ids is None else False

    unknown = False
    for resource_type in REGIONAL_RESOURCE_TYPES:
        try:
            resp = waf.list_resources_for_web_acl(WebACLArn=acl['ARN'], ResourceType=resource_type)
        except Exception as exc:
            if is_permission_error(exc):
                raise
            if error_code(exc) in UNSUPPORTED_TYPE_ERRORS:
                continue  # resource type not offered in this region: nothing attached
            unknown = True
            continue
        if resp.get('ResourceArns'):
            return True
    return None if unknown else False
