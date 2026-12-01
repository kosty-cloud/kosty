from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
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
        counts = metric_values(cw, [(api['id'], 'AWS/ApiGateway', 'Count', [{'Name': 'ApiName', 'Value': api['name']}])
                                    for api in apis], start, end, 86400, 'Sum') if apis else {}
        for api in apis:
            try:
                if api['id'] not in counts:
                    continue  # metric unknown (error recorded), not zero traffic
                total = sum(counts[api['id']])
                if total == 0:
                    findings.append(Finding(
                        check_id="aws-apigateway-001", service="APIGateway",
                        resource_id=api['name'], region=region, account_id=account_id,
                        issue=f"API unused (0 requests in {days} days)",
                        severity=Severity.LOW, finding_type=FindingType.COST,
                        risk="Unused API surface (REST APIs have no fixed monthly charge, except a stage "
                             "cache, billed hourly)",
                    ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
