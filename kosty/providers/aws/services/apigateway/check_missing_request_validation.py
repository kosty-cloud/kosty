from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.arn_utils import partition_of
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3

# Methods named in the finding text (the count says how many in all).
_NAMED = 5


@register_check(check_id="aws-apigateway-009", service="APIGateway", provider="aws", finding_type=FindingType.SECURITY, description="Find methods without request validation")
def check_missing_request_validation(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag REST APIs whose methods accept requests no validator checks.

    A method is validated when its requestValidatorId names a validator of the API that checks
    the body or the parameters (GetRequestValidators). 3.13.0 only asked whether the API had a
    validator at all: one no method used made the API clean (lot 188). The methods come with
    their resources (GetResources with embed=methods, as apigateway-003), one call per page; CORS
    preflight (OPTIONS) methods are left out, and so are methods with nothing a validator could
    check (_validatable: a plain GET), which every REST API has (review of lot 188).
    """
    apigw = session.client('apigateway', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for api in iter_items(apigw, 'get_rest_apis', 'items'):
            try:
                validating = {v.get('id') for v in iter_items(apigw, 'get_request_validators', 'items',
                                                               restApiId=api['id'])
                              if v.get('validateRequestBody') or v.get('validateRequestParameters')}
                unvalidated = [f"{name} {res.get('path', '/')}"
                               for res in iter_items(apigw, 'get_resources', 'items', restApiId=api['id'],
                                                     embed=['methods'])
                               for name, method in (res.get('resourceMethods') or {}).items()
                               if name.upper() != 'OPTIONS' and _validatable(method or {})
                               and (method or {}).get('requestValidatorId') not in validating]
                if unvalidated:
                    named = ', '.join(unvalidated[:_NAMED]) + (', …' if len(unvalidated) > _NAMED else '')
                    findings.append(Finding(
                        check_id="aws-apigateway-009", service="APIGateway",
                        resource_id=api['name'], region=region, account_id=account_id,
                        arn=f"arn:{partition_of(region)}:apigateway:{region}::/restapis/{api['id']}",
                        issue=f"No request validation on {len(unvalidated)} method(s): {named}",
                        severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                        risk="Malformed requests reach backend without validation",
                    ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def _validatable(method) -> bool:
    """A method a request validator has something to check on: request parameters it declares
    (required or not) or a request model (the body). API Gateway validates the required parameters
    and the body against the method's model (API Gateway Developer Guide, "Request validation for
    REST APIs"); without either a validator checks nothing."""
    return bool(method.get('requestParameters') or method.get('requestModels'))
