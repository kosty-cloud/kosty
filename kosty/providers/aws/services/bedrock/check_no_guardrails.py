import re
import json
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import error_code, handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.services.bedrock._usage import bedrock_used
from typing import List, Optional, Tuple, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3

# Organizations errors meaning "no organization-level enforcement applies".
_NO_ORG_POLICY_CODES = frozenset({
    'AWSOrganizationsNotInUseException',
    'EffectivePolicyNotFoundException',
})


@register_check(check_id="aws-bedrock-003", service="Bedrock", provider="aws", finding_type=FindingType.SECURITY, description="Check if Bedrock Guardrails are configured")
def check_no_guardrails(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Report whether Bedrock calls in this region are protected by an enforced guardrail.

    A guardrail only applies to calls that name it, unless it is enforced for
    the whole account (ListEnforcedGuardrailsConfiguration) or the whole
    organization (an AWS Organizations BEDROCK_POLICY, read through
    DescribeEffectivePolicy). One finding per region states which case holds:
    no guardrail (HIGH), guardrails present but none enforced (MEDIUM), or
    enforced at account/organization level (INFO).
    """
    bedrock = session.client('bedrock', region_name=region)
    account_id = get_account_id(session)
    findings = []
    if not bedrock_used(session, region):
        return findings  # Bedrock unused in this region: no invocation to protect
    try:
        guardrails = list(iter_items(bedrock, 'list_guardrails', 'guardrails'))
        account_configs = _account_enforced_configs(bedrock)
        org_identifiers, org_note, org_partial = _organization_enforced_identifiers(session, account_id, region)
        # A configuration limited to some models (modelEnforcement) leaves the
        # other models' invocations unguarded: not "enforced" for the region.
        partial = [_identifier(c) for c in account_configs if not _covers_all(c.get('modelEnforcement'))] \
            + org_partial
        account_configs = [c for c in account_configs if _covers_all(c.get('modelEnforcement'))]

        enforced_by = []
        if account_configs:
            enforced_by.append('account')
        if org_identifiers:
            enforced_by.append('organization')
        details = {'guardrail_count': len(guardrails), 'enforced_by': enforced_by}
        if org_note:
            details['organization_enforcement'] = org_note

        if enforced_by:
            enforced = [_identifier(c) for c in account_configs] + org_identifiers
            details.update(guardrail_state='enforced', enforced_guardrails=enforced)
            findings.append(Finding(
                check_id="aws-bedrock-003", service="Bedrock",
                resource_id="bedrock-guardrails", region=region, account_id=account_id,
                issue=f"Bedrock Guardrail enforced at {' and '.join(enforced_by)} level",
                severity=Severity.INFO, finding_type=FindingType.SECURITY,
                risk="Model invocations in this region are evaluated by the enforced guardrail",
                details=details,
            ))
        elif partial:
            details.update(guardrail_state='partially_enforced', enforced_guardrails=partial)
            findings.append(Finding(
                check_id="aws-bedrock-003", service="Bedrock",
                resource_id="bedrock-guardrails", region=region, account_id=account_id,
                issue="Bedrock Guardrail enforced for some models only",
                severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                risk="The enforced guardrail is limited to some models (model enforcement): invocations of "
                     "the other models run unprotected" + _note_suffix(org_note),
                details=details,
            ))
        elif guardrails:
            details['guardrail_state'] = 'not_enforced'
            findings.append(Finding(
                check_id="aws-bedrock-003", service="Bedrock",
                resource_id="bedrock-guardrails", region=region, account_id=account_id,
                issue="Bedrock Guardrails exist but none is enforced at account or organization level",
                severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                risk="Guardrails only apply to calls that name them; other model invocations run unprotected"
                     + _note_suffix(org_note),
                details=details,
            ))
        else:
            details['guardrail_state'] = 'none'
            findings.append(Finding(
                check_id="aws-bedrock-003", service="Bedrock",
                resource_id="bedrock-guardrails", region=region, account_id=account_id,
                issue="No Bedrock Guardrails configured",
                severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                risk="No protection against prompt injection or PII leakage in responses"
                     + _note_suffix(org_note),
                details=details,
            ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


_UNSUPPORTED = ('OperationNotPageableError', 'UnknownOperationException', 'UnsupportedOperation',
                'InvalidAction')


def _account_enforced_configs(bedrock) -> List[dict]:
    """Return the account-level enforced guardrail configurations in this region."""
    configs = []
    try:
        paginator = bedrock.get_paginator('list_enforced_guardrails_configuration')
        for page in paginator.paginate():
            configs.extend(page.get('guardrailsConfig', []))
    except Exception as exc:
        # Operation not available in this region / partition, or unknown to an
        # older botocore: no account-level enforcement, the rest of the check runs.
        if type(exc).__name__ in _UNSUPPORTED or error_code(exc) in _UNSUPPORTED:
            return []
        raise
    return configs


def _organization_enforced_identifiers(session, account_id: str, region: str) -> Tuple[List[str], Optional[str]]:
    """Return (guardrail identifiers enforced by the organization in region, note).

    Reads the account's effective BEDROCK_POLICY. No organization, or no
    effective policy, means no enforcement. Any other failure (for example a
    missing organizations:DescribeEffectivePolicy permission) does not fail
    the check: the account-level result is still reported, with a note that
    organization-level enforcement was not verified.
    """
    try:
        org = session.client('organizations')
        response = org.describe_effective_policy(PolicyType='BEDROCK_POLICY', TargetId=account_id)
    except Exception as exc:
        code = getattr(exc, 'response', {}).get('Error', {}).get('Code') or type(exc).__name__
        if code in _NO_ORG_POLICY_CODES:
            return [], None, []
        return [], f"not verified ({code})", []

    try:
        content = json.loads(response.get('EffectivePolicy', {}).get('PolicyContent') or '{}')
    except (TypeError, ValueError):
        return [], "not verified (unreadable policy content)", []

    region_configs = content.get('bedrock', {}).get('guardrail_inference', {}).get(region, {})
    identifiers, partial = [], []
    for config in region_configs.values() if isinstance(region_configs, dict) else []:
        identifier = config.get('identifier') if isinstance(config, dict) else None
        # Effective policies normally hold plain values; tolerate the
        # {"@@assign": ...} operator form used in attached policies.
        if isinstance(identifier, dict):
            identifier = identifier.get('@@assign')
        if isinstance(identifier, str) and identifier:
            enforcement = config.get('model_enforcement')
            (identifiers if _covers_all(_assigned(enforcement)) else partial).append(identifier)
    return identifiers, None, partial


def _assigned(value):
    """The value of an organization policy key, {"@@assign": v} or v."""
    return value.get('@@assign') if isinstance(value, dict) and '@@assign' in value else value


# Foundation embedding model ids (not custom-model ARNs that merely contain "embed").
_EMBEDDING_MODEL = re.compile(r'(?:[a-z]+\.)?(?:amazon\.titan-embed|cohere\.embed|amazon\.nova-[\w-]*embed|twelvelabs\.[\w-]*embed)')


def _covers_all(enforcement) -> bool:
    """A guardrail configuration applied to every model: no model enforcement,
    or ALL models included and none excluded (API: modelEnforcement
    includedModels / excludedModels; BEDROCK_POLICY: model_enforcement)."""
    if not isinstance(enforcement, dict) or not enforcement:
        return True
    included = _assigned(enforcement.get('includedModels', enforcement.get('included_models'))) or []
    excluded = _assigned(enforcement.get('excludedModels', enforcement.get('excluded_models'))) or []
    if isinstance(included, str):
        included = [included]
    if isinstance(excluded, str):
        excluded = [excluded]
    # Embedding models return vectors, not text: excluding them (AWS's own
    # example policy) leaves every text invocation guarded.
    excluded = [m for m in excluded if not _EMBEDDING_MODEL.match(str(m).lower())]
    return (not included or any(str(m).upper() == 'ALL' for m in included)) and not excluded


def _identifier(config) -> str:
    return f"{config.get('guardrailArn') or config.get('guardrailId', '')}:{config.get('guardrailVersion', '')}"


def _note_suffix(org_note: Optional[str]) -> str:
    """Append the organization-lookup note to a risk text when there is one."""
    return f" (organization-level enforcement {org_note})" if org_note else ""
