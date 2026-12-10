from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.arn_utils import partition_of
from kosty.providers.aws.cloudwatch_utils import metric_values
from kosty.providers.aws.services._age import created_after
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-apigateway-001", service="APIGateway", provider="aws", finding_type=FindingType.COST, description="Find APIs with zero requests")
def check_unused_apis(session: 'boto3.Session', region: str, days=30, **kwargs) -> List[Finding]:
    """Flag REST APIs generating no traffic — pure cost."""
    apigw = session.client('apigateway', region_name=region)
    cw = session.client('cloudwatch', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        end = datetime.now(timezone.utc)
        start = end - timedelta(days=days)
        apis = [api for api in iter_items(apigw, 'get_rest_apis', 'items')
                if not created_after(api.get('createdDate'), start)]  # too new to judge
        # REST API metrics have no API id dimension: CloudWatch sums the
        # traffic of every REST API of the same name under ApiName (API Gateway
        # Developer Guide, "Amazon API Gateway dimensions and metrics"). One
        # query per name; a name with traffic says nothing of which of its
        # APIs served it, so none of them is reported.
        named = {}
        for api in apis:
            named.setdefault(api['name'], []).append(api)
        counts = metric_values(cw, [(name, 'AWS/ApiGateway', 'Count', [{'Name': 'ApiName', 'Value': name}])
                                    for name in named], start, end, 86400, 'Sum') if apis else {}
        for api in apis:
            try:
                if api['name'] not in counts:
                    continue  # metric unknown (error recorded), not zero traffic
                total = sum(counts[api['name']])
                if total == 0:
                    shared = len(named[api['name']])
                    findings.append(Finding(
                        check_id="aws-apigateway-001", service="APIGateway",
                        # the id: REST API names need not be unique
                        resource_id=api['id'], region=region, account_id=account_id,
                        issue=f"API {api['name']} unused (0 requests in {days} days)",
                        severity=Severity.LOW, finding_type=FindingType.COST,
                        risk="Unused API surface (REST APIs have no fixed monthly charge, except a stage "
                             "cache, billed hourly)"
                             + (f"; the {shared} REST APIs named {api['name']} share their metrics:"
                                f" none of them had a request" if shared > 1 else ""),
                        arn=f"arn:{partition_of(region)}:apigateway:{region}::/restapis/{api['id']}",
                    ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
