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


@register_check(check_id="aws-apigateway-001", service="APIGateway", provider="aws", finding_type=FindingType.COST, description="Find REST APIs with zero requests")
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
        # traffic of every REST API of the same ApiName (API Gateway Developer
        # Guide, "Amazon API Gateway dimensions and metrics"). One query per
        # ApiName; an ApiName with traffic says nothing of which of its APIs
        # served it, so none of them is reported.
        named = {}
        for api in apis:
            named.setdefault(_metric_name(api), []).append(api)
        # "The SampleCount statistic represents this metric" (Count, same page)
        counts = metric_values(cw, [(name, 'AWS/ApiGateway', 'Count', [{'Name': 'ApiName', 'Value': name}])
                                    for name in named], start, end, 86400, 'SampleCount') if apis else {}
        for api in apis:
            try:
                metric = _metric_name(api)
                if metric not in counts:
                    continue  # metric unknown (error recorded), not zero traffic
                total = sum(counts[metric])
                if total == 0:
                    shared = len(named[metric])
                    findings.append(Finding(
                        check_id="aws-apigateway-001", service="APIGateway",
                        # the id: REST API names need not be unique
                        resource_id=api['id'], resource_name=api['name'],
                        region=region, account_id=account_id,
                        issue=f"API {api['name']} unused (0 requests in {days} days)",
                        severity=Severity.LOW, finding_type=FindingType.COST,
                        risk="Unused API surface (REST APIs have no fixed monthly charge, except a stage "
                             "cache, billed hourly)"
                             + (f"; the {shared} REST APIs whose CloudWatch ApiName is {metric} share their"
                                f" metrics: none of them had a request" if shared > 1 else ""),
                        arn=f"arn:{partition_of(region)}:apigateway:{region}::/restapis/{api['id']}",
                    ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def _metric_name(api) -> str:
    """The ApiName dimension of REST API *api*'s metrics: "API Gateway removes
    non-ASCII characters from the ApiName dimension before sending metrics to
    CloudWatch. If the APIName contains no ASCII characters, the API ID is used
    as the ApiName" (API Gateway Developer Guide, "Amazon API Gateway
    dimensions and metrics")."""
    return ''.join(c for c in api['name'] if ord(c) < 128) or api['id']
