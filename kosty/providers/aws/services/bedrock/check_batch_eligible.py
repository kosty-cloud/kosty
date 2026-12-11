from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.services.bedrock._logs_insights import (
    as_number, cloudwatch_log_group, model_ids, query_window, run_query,
)
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


# Models that support batch inference, by model id: the table of the Bedrock user guide
# page "Supported Regions and models for batch inference" (checked 2026-12). A model missing
# from it (Stability, Cohere, Titan Text, Claude Opus 4.1, Claude Mythos ...) has no batch
# inference: no finding. A context-length variant (":200k"), a custom or imported model
# (model_ids gives none; the page's "Custom model support" column lists some) or an id kosty
# does not know is not judged: no finding either (conservative).
# Provisioned models are never reported ("Batch inference isn't supported for provisioned models",
# page "Process multiple prompts with batch inference"). Regions are not checked: the risk
# text says "where available".
BATCH_MODELS = frozenset({
    'amazon.nova-2-multimodal-embeddings-v1:0', 'amazon.nova-2-lite-v1:0', 'amazon.nova-lite-v1:0',
    'amazon.nova-micro-v1:0', 'amazon.nova-premier-v1:0', 'amazon.nova-pro-v1:0',
    'amazon.titan-embed-image-v1', 'amazon.titan-embed-text-v2:0',
    'anthropic.claude-3-haiku-20240307-v1:0', 'anthropic.claude-3-opus-20240229-v1:0',
    'anthropic.claude-3-sonnet-20240229-v1:0', 'anthropic.claude-3-5-haiku-20241022-v1:0',
    'anthropic.claude-3-5-sonnet-20240620-v1:0', 'anthropic.claude-3-5-sonnet-20241022-v2:0',
    'anthropic.claude-3-7-sonnet-20250219-v1:0', 'anthropic.claude-haiku-4-5-20251001-v1:0',
    'anthropic.claude-opus-4-5-20251101-v1:0', 'anthropic.claude-opus-4-6-v1', 'anthropic.claude-opus-5',
    'anthropic.claude-sonnet-4-20250514-v1:0', 'anthropic.claude-sonnet-4-5-20250929-v1:0',
    'anthropic.claude-sonnet-4-6',
    'deepseek.v3.2', 'deepseek.v3-v1:0',
    'google.gemma-3-12b-it', 'google.gemma-3-27b-it', 'google.gemma-3-4b-it',
    'meta.llama3-1-405b-instruct-v1:0', 'meta.llama3-1-70b-instruct-v1:0', 'meta.llama3-1-8b-instruct-v1:0',
    'meta.llama3-2-11b-instruct-v1:0', 'meta.llama3-2-1b-instruct-v1:0', 'meta.llama3-2-3b-instruct-v1:0',
    'meta.llama3-2-90b-instruct-v1:0', 'meta.llama3-3-70b-instruct-v1:0',
    'meta.llama4-maverick-17b-instruct-v1:0', 'meta.llama4-scout-17b-instruct-v1:0',
    'minimax.minimax-m2', 'minimax.minimax-m2.1',
    'mistral.devstral-2-123b', 'mistral.magistral-small-2509', 'mistral.ministral-3-14b-instruct',
    'mistral.ministral-3-8b-instruct', 'mistral.ministral-3-3b-instruct', 'mistral.mistral-large-2407-v1:0',
    'mistral.mistral-large-3-675b-instruct', 'mistral.mistral-small-2402-v1:0',
    'mistral.voxtral-mini-3b-2507', 'mistral.voxtral-small-24b-2507',
    'moonshot.kimi-k2-thinking', 'moonshotai.kimi-k2.5',
    'nvidia.nemotron-nano-12b-v2', 'nvidia.nemotron-nano-9b-v2', 'nvidia.nemotron-nano-3-30b',
    'openai.gpt-oss-safeguard-120b', 'openai.gpt-oss-safeguard-20b', 'openai.gpt-oss-120b-1:0',
    'openai.gpt-oss-20b-1:0',
    'qwen.qwen3-235b-a22b-2507-v1:0', 'qwen.qwen3-32b-v1:0', 'qwen.qwen3-coder-480b-a35b-v1:0',
    'qwen.qwen3-coder-next', 'qwen.qwen3-next-80b-a3b', 'qwen.qwen3-vl-235b-a22b',
    'qwen.qwen3-coder-30b-a3b-v1:0',
    'zai.glm-4.7', 'zai.glm-4.7-flash',
})


def batch_supported(model_id: str) -> bool:
    """A model id of BATCH_MODELS, or a cross-Region inference profile id of one (its
    geography prefix, ``us.`` / ``eu.`` / ``global.`` ..., before the model id)."""
    model_id = str(model_id or '').lower()
    return model_id in BATCH_MODELS or model_id.split('.', 1)[-1] in BATCH_MODELS


@register_check(check_id="aws-bedrock-012", service="Bedrock", provider="aws", finding_type=FindingType.COST, description="Detect On-Demand workloads eligible for Batch Inference", requires_deep=True)
def check_on_demand_batch_eligible(session: 'boto3.Session', region: str, days=7, deep=False, **kwargs) -> List[Finding]:
    """Heuristic: flag burst invocation patterns that could use batch inference (50% lower price).

    Only non-streaming calls (Converse, InvokeModel) of a model that supports batch
    inference count. The baseline is the mean per active hour (an hour with at least one
    such call): a peak above five times it and above 50 calls is a burst. A median would
    not help the known false positive, an interactive service busy by day with a trickle
    of calls (a canary) the other hours: its typical active hour is then the trickle too;
    the risk text asks to check that the workload can wait for asynchronous results.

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
        log_group = cloudwatch_log_group(bedrock.get_model_invocation_logging_configuration())
        if not log_group:
            return findings   # no CloudWatch Logs destination (S3 only is recorded)

        start_s, end_s = query_window(days)

        rows = run_query(
            logs,
            logGroupName=log_group, startTime=start_s, endTime=end_s,
            # Streaming calls (ConverseStream, InvokeModelWithResponseStream: the logged
            # `operation`, "The API operation called") are interactive: not counted. The
            # burst filters run in the query and limit 10000 keeps every model (`limit 10`
            # let ten bursting models without batch inference hide the others).
            queryString='filter operation in ["Converse", "InvokeModel"] | stats count() as n by modelId, datefloor(@timestamp, 1h) as hour | stats max(n) as peak, avg(n) as perActiveHour by modelId | filter peak > perActiveHour * 5 and peak > 50 | sort peak desc | limit 10000'
        )
        if rows is None:
            return findings  # failed, cancelled or timed out (recorded by run_query): no partial guess

        for row in rows:
            d = {f['field']: f['value'] for f in row}
            model = d.get('modelId', '')
            peak = int(as_number(d.get('peak')))
            avg = as_number(d.get('perActiveHour'))
            if not (peak > 50 and avg > 0):
                continue
            # the model itself (an application inference profile's through GetInferenceProfile)
            models = model_ids(session, bedrock, region, model)
            if models and all(batch_supported(m) for m in models):
                via = f" (application inference profile of {', '.join(models)})" if 'application-inference-profile/' in model else ''
                findings.append(Finding(
                    check_id="aws-bedrock-012", service="Bedrock",
                    resource_id=model, region=region, account_id=account_id,
                    issue=f"Burst pattern ({peak} req/h peak vs {round(avg)} per active hour) of non-streaming calls — batch-eligible{via}",
                    severity=Severity.MEDIUM, finding_type=FindingType.COST,
                    # Amazon Bedrock pricing: "select foundation models ... for batch inference at a
                    # 50% lower price compared to on-demand inference pricing"
                    risk="Batch inference is offered for select models (this one among them, where available) at a"
                         " 50% lower price than on-demand; it is asynchronous (prompts and results in Amazon S3):"
                         " only for calls that can wait",
                ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
