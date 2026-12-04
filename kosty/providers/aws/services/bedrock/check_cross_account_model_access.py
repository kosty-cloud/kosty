import json
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.arn_utils import partition_of
from kosty.providers.aws.services.s3._pab import account_pab, bucket_pab, policies_restricted
from kosty.providers.aws.policy_utils import public_statements, statements
from kosty.providers.aws.pagination import iter_items
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-bedrock-010", service="Bedrock", provider="aws", finding_type=FindingType.SECURITY, description="Check training data S3 buckets for cross-account access")
def check_cross_account_model_access(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag custom model training data accessible by external accounts."""
    from kosty.providers.aws.services.bedrock._usage import bedrock_used
    if not bedrock_used(session, region):
        return []   # no custom model, no invocation (or no Bedrock in this region)
    bedrock = session.client('bedrock', region_name=region)
    s3 = session.client('s3')
    account_id = get_account_id(session)
    findings = []
    try:
        checked = set()
        account_block = None
        for model in iter_items(bedrock, 'list_custom_models', 'modelSummaries'):
            try:
                detail = bedrock.get_custom_model(modelIdentifier=model['modelName'])
                uri = detail.get('trainingDataConfig', {}).get('s3Uri', '')
                if not uri or not uri.startswith('s3://'):
                    continue
                bucket = uri.split('/')[2]
                if bucket in checked:
                    continue
                checked.add(bucket)
                try:
                    policy = json.loads(s3.get_bucket_policy(Bucket=bucket)['Policy'])
                    public = public_statements(policy)
                    if public:
                        # Block Public Access (RestrictPublicBuckets) neutralises a
                        # public policy: only the explicit external accounts remain.
                        if account_block is None:
                            account_block = account_pab(session, account_id, region)
                        if policies_restricted(account_block, bucket_pab(s3, bucket)):
                            # A public policy under RestrictPublicBuckets: only the
                            # owner account and AWS services keep access, the
                            # named accounts included (S3 Block Public Access guide).
                            continue
                    for stmt in statements(policy):
                        if stmt in public:
                            issue = "Training data bucket has wildcard principal"
                        else:
                            external = _external_accounts(stmt, account_id)
                            if not external:
                                continue
                            issue = f"Training data bucket shared with account(s) {', '.join(external)}"
                        findings.append(Finding(
                            check_id="aws-bedrock-010", service="Bedrock",
                            resource_id=bucket, region=region, account_id=account_id,
                            arn=f"arn:{partition_of(region)}:s3:::{bucket}",
                            issue=issue,
                            severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                            risk="Unauthorized access to model training data",
                        ))
                        break
                except Exception as _exc:
                    handle_check_error(_exc)
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def _external_accounts(stmt, account_id: str) -> List[str]:
    """Accounts other than *account_id* an Allow statement grants (AWS principals)."""
    if not isinstance(stmt, dict) or stmt.get('Effect') != 'Allow':
        return []
    principal = stmt.get('Principal')
    aws = principal.get('AWS', []) if isinstance(principal, dict) else []
    accounts = []
    if principal == '*' or aws == '*' or (isinstance(aws, list) and '*' in aws):
        # Principal "*" pinned by a condition to other accounts (aws:PrincipalAccount,
        # aws:PrincipalArn): not public, but shared with them
        from kosty.providers.aws.services.iam.check_cross_account_no_external_id import _condition_accounts
        for account in _condition_accounts(stmt.get('Condition')):
            if account != account_id and account not in accounts:
                accounts.append(account)
    for value in aws if isinstance(aws, list) else [aws]:
        value = str(value)
        account = value if value.isdigit() else (value.split(':')[4] if value.startswith('arn:') and
                                                 len(value.split(':')) > 4 else '')
        if account and account != account_id and account not in accounts:
            accounts.append(account)
    return accounts
