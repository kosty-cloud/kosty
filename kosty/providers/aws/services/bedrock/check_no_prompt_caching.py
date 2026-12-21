import re
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-bedrock-007", service="Bedrock", provider="aws", finding_type=FindingType.COST, description="Check if prompt caching is being used")
def check_no_prompt_caching(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag accounts with cache-compatible models but no caching verified."""
    findings = []
    # Advisory only: nothing here can verify whether an application uses
    # prompt caching, so report it once per scan (not per region) as INFO.
    primary = kwargs.get('primary_region')
    if primary and region != primary:
        return findings
    from kosty.providers.aws.services.bedrock._usage import bedrock_used
    # Reported once, on the primary region, when Bedrock is used in ANY scanned
    # region (its models are listed where it is used).
    used = [r for r in (kwargs.get('scan_regions') or (region,)) if bedrock_used(session, r)]
    if not used:
        return findings   # Bedrock unused: nothing to cache
    account_id = get_account_id(session)
    try:
        models = _foundation_models(session, used)
        # one per model (the :28k / :200k context variants are the same model)
        compatible = sorted({re.sub(r':\d+k$', '', str(m.get('modelId', '')))
                             for m in models.get('modelSummaries', []) if supports_prompt_caching(m)})
        if compatible:
            findings.append(Finding(
                check_id="aws-bedrock-007", service="Bedrock",
                resource_id="prompt-caching", region=region, account_id=account_id,
                issue=f"{len(compatible)} cache-compatible models — verify caching is enabled in your app",
                severity=Severity.INFO, finding_type=FindingType.COST,
                risk="Up to 90% savings on repeated system prompts if caching enabled",
            ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


# Models that support prompt caching (Bedrock user guide, "Prompt caching",
# table of models supporting explicit prompt caching): Claude Haiku / Opus 4.5+,
# Sonnet 4.6+, every Claude 5 family; Nova Micro / Lite / Pro, Nova 2 Lite,
# Ergo; OpenAI GPT-5.6+. Not Claude 3.x, Nova Premier, embeddings or images.
_CLAUDE = re.compile(r'anthropic\.claude-(fable|mythos|opus|sonnet|haiku)-(\d+)(?:-(\d{1,2})(?!\d))?')
_CLAUDE_MIN = {'opus': (4, 5), 'haiku': (4, 5), 'sonnet': (4, 6), 'fable': (5, 0), 'mythos': (5, 0)}
_GPT = re.compile(r'openai\.gpt-(\d+)(?:\.(\d+))?')
_AMAZON = re.compile(r'amazon\.(?:nova-(?:micro|lite|pro)-v\d|nova-2-lite-v\d|ergo-\d)')


def supports_prompt_caching(model) -> bool:
    model_id = str(model.get('modelId', '')).lower()
    match = _CLAUDE.match(model_id)
    if match:
        version = (int(match.group(2)), int(match.group(3) or 0))
        return version >= _CLAUDE_MIN[match.group(1)]
    match = _GPT.match(model_id)
    if match:
        return (int(match.group(1)), int(match.group(2) or 0)) >= (5, 6)
    return bool(_AMAZON.match(model_id))


def _foundation_models(session, regions):
    """ListFoundationModels from the first used region that answers (an SCP may
    deny one region); the last error is raised when none does."""
    error = None
    for name in regions:
        try:
            return session.client('bedrock', region_name=name).list_foundation_models()
        except Exception as exc:   # noqa: BLE001 - next region, then raised
            error = exc
    raise error
