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
    Cognito, App Runner, Verified Access, ELB proxy, AgentCore gateway); a
    resource type the region does not support is skipped. Any other error on
    one resource type, a permission error included (each type also needs the
    associated service's own action, e.g. appsync:ListResourcesForWebACL),
    is recorded through handle_check_error and makes the answer unknown, so the
    ACL is not reported on a guess; the other types are still checked.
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
            if _unknown_association(exc):
                return None   # unknown (as for the regional types): not reported on a guess
        return None if ids is None else False

    unknown = False
    for resource_type in REGIONAL_RESOURCE_TYPES:
        try:
            resp = waf.list_resources_for_web_acl(WebACLArn=acl['ARN'], ResourceType=resource_type)
        except Exception as exc:
            # a type not offered in this region has nothing attached; any other
            # error leaves this ACL's association unknown
            unknown = _unknown_association(exc) or unknown
            continue
        if resp.get('ResourceArns'):
            return True
    return None if unknown else False


def _unknown_association(exc):
    """False for a resource type the API does not offer here (nothing attached).

    Otherwise (permission error included) the error is recorded through
    handle_check_error, which re-raises only credential errors and permission
    errors outside the engine, and True is returned: association unknown.
    """
    if not is_permission_error(exc) and error_code(exc) in UNSUPPORTED_TYPE_ERRORS:
        return False
    handle_check_error(exc)
    return True
