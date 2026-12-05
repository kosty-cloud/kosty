from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.services.bedrock._logs_insights import run_query
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


def premium_model(model_id: str) -> bool:
    """A premium Anthropic model, by family whatever the version
    (anthropic.claude-sonnet-4-5-..., anthropic.claude-opus-5,
    global.anthropic.claude-3-7-sonnet-...); Haiku is the small one."""
    model_id = str(model_id or '').lower()
    return ('claude' in model_id and 'haiku' not in model_id
            and any(family in model_id for family in ('opus', 'sonnet', 'mythos', 'fable')))


@register_check(check_id="aws-bedrock-011", service="Bedrock", provider="aws", finding_type=FindingType.COST, description="Detect premium models used for simple tasks", requires_deep=True)
def check_premium_model_for_simple_tasks(session: 'boto3.Session', region: str, days=7, deep=False, **kwargs) -> List[Finding]:
    """Heuristic: flag premium models handling short prompts — likely over-specced.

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

        end_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
        start_ms = int((datetime.now(timezone.utc) - timedelta(days=days)).timestamp() * 1000)

        rows = run_query(
            logs,
            logGroupName=log_group, startTime=start_ms, endTime=end_ms,
            queryString="fields modelId, input.inputTokenCount, output.outputTokenCount | stats avg(input.inputTokenCount) as avgIn, avg(output.outputTokenCount) as avgOut, count() as n by modelId | sort n desc | limit 20"
        )
        if rows is None:
            return findings  # failed, cancelled or timed out (recorded by run_query): no partial guess

        for row in rows:
            d = {f['field']: f['value'] for f in row}
            model = d.get('modelId', '').lower()
            avg_in = float(d.get('avgIn', 0) or 0)
            avg_out = float(d.get('avgOut', 0) or 0)
            n = int(d.get('n', 0) or 0)
            if premium_model(model) and avg_in < 500 and avg_out < 150 and n > 100:
                findings.append(Finding(
                    check_id="aws-bedrock-011", service="Bedrock",
                    resource_id=model, region=region, account_id=account_id,
                    issue=f"Premium model for simple tasks (avg {int(avg_in)} in / {int(avg_out)} out, {n} calls)",
                    severity=Severity.MEDIUM, finding_type=FindingType.COST,
                    risk="Short prompts and answers: a Haiku-class model costs a fraction of this one",
                ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
