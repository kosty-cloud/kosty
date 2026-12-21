import json
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import error_code, handle_check_error
from kosty.providers.aws.pagination import iter_items
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-bedrock-002", service="Bedrock", provider="aws", finding_type=FindingType.COST, description="Check if AWS Budget exists for Bedrock spend", region_scope="global")
def check_no_budget_limits(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag accounts with no spend guardrail on GenAI usage."""
    budgets = session.client('budgets', region_name='us-east-1')
    account_id = get_account_id(session)
    findings = []
    try:
        params = {'AccountId': account_id}
        # Budgets defined with a FilterExpression only show it when asked
        # (parameter unknown to older botocore releases, hence the guard).
        if 'ShowFilterExpression' in budgets.meta.service_model.operation_model('DescribeBudgets').input_shape.members:
            params['ShowFilterExpression'] = True
        try:
            all_budgets = list(iter_items(budgets, 'describe_budgets', 'Budgets', **params))
        except Exception as exc:
            # DescribeBudgets answers NotFoundException when the account has no
            # budget at all: exactly the case this check reports.
            if error_code(exc) != 'NotFoundException':
                raise
            all_budgets = []
        has_bedrock = any(
            'bedrock' in b.get('BudgetName', '').lower()
            or any('bedrock' in str(f).lower() for f in b.get('CostFilters', {}).values())
            or 'bedrock' in json.dumps(_without_not(b.get('FilterExpression', {})), default=str).lower()
            for b in all_budgets
        )
        if not has_bedrock:
            findings.append(Finding(
                check_id="aws-bedrock-002", service="Bedrock",
                resource_id="bedrock-budget", region=region, account_id=account_id,
                issue="No AWS Budget for Bedrock spend",
                severity=Severity.HIGH, finding_type=FindingType.COST,
                risk="Stolen API key = unlimited GenAI spend with no alert",
            ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def _without_not(expression):
    """A budget FilterExpression without its Not branches: a budget that
    excludes Bedrock does not track Bedrock spend."""
    if isinstance(expression, dict):
        return {k: _without_not(v) for k, v in expression.items() if k != 'Not'}
    if isinstance(expression, list):
        return [_without_not(v) for v in expression]
    return expression
