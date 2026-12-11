from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.services.bedrock._logs_insights import as_number, query_window, run_query
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-bedrock-012", service="Bedrock", provider="aws", finding_type=FindingType.COST, description="Detect On-Demand workloads eligible for Batch Inference", requires_deep=True)
def check_on_demand_batch_eligible(session: 'boto3.Session', region: str, days=7, deep=False, **kwargs) -> List[Finding]:
    """Heuristic: flag burst invocation patterns that could use the 50%-cheaper Batch API.

    Registered with requires_deep=True: the engine only runs it with --deep,
    because the CloudWatch Logs Insights query is billed per GB scanned and
    polls for up to 30 seconds per region.
    """
    findings = []
    if not deep:
        return findings
    from kosty.providers.aws.services.bedrock._usage import bedrock_used
    if not bedrock_used(session, region):
        return findings   # no invocation to analyse (or no Bedrock in this region)
    account_id = get_account_id(session)

    try:
        bedrock = session.client('bedrock', region_name=region)
        logs = session.client('logs', region_name=region)
        config = bedrock.get_model_invocation_logging_configuration()
        log_group = config.get('loggingConfig', {}).get('cloudWatchConfig', {}).get('logGroupName', '')
        if not log_group:
            return findings

        start_s, end_s = query_window(days)

        rows = run_query(
            logs,
            logGroupName=log_group, startTime=start_s, endTime=end_s,
            queryString="fields modelId | stats count() as n by modelId, datefloor(@timestamp, 1h) as hour | stats max(n) as peak, avg(n) as perActiveHour by modelId | filter peak > perActiveHour * 5 | sort peak desc | limit 10"
        )
        if rows is None:
            return findings  # failed, cancelled or timed out (recorded by run_query): no partial guess

        for row in rows:
            d = {f['field']: f['value'] for f in row}
            model = d.get('modelId', '')
            peak = int(as_number(d.get('peak')))
            avg = as_number(d.get('perActiveHour'))
            if peak > 50 and avg > 0:
                findings.append(Finding(
                    check_id="aws-bedrock-012", service="Bedrock",
                    resource_id=model, region=region, account_id=account_id,
                    issue=f"Burst pattern ({peak} req/h peak vs {round(avg)} per active hour) — batch-eligible",
                    severity=Severity.MEDIUM, finding_type=FindingType.COST,
                    risk="Batch Inference API is 50% cheaper for non-real-time workloads",
                ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
