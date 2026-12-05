import json
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.arn_utils import partition_of
from kosty.providers.aws.services.s3._pab import (account_pab, bucket_pab, delegates_to_access_points,
                                                  policies_restricted, public_access_points)
from kosty.providers.aws.services.s3._regions import bucket_location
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
                    elif delegates_to_access_points(policy, account_id):
                        # Delegated to the account's access points: as s3-009, an
                        # Internet-origin access point with a public policy opens the
                        # data to everyone (Block Public Access of the account, bucket
                        # and access point respected).
                        if account_block is None:
                            account_block = account_pab(session, account_id, region)
                        if not policies_restricted(account_block, bucket_pab(s3, bucket)):
                            try:
                                location = bucket_location(session, s3, bucket)
                                points = public_access_points(session, account_id, bucket,
                                                              location['LocationConstraint'] or 'us-east-1')
                            except Exception as _exc:
                                # recorded; the statements below (another account named
                                # beside the delegation) are still read
                                handle_check_error(_exc)
                                points = []
                            if points:
                                findings.append(Finding(
                                    check_id="aws-bedrock-010", service="Bedrock",
                                    resource_id=bucket, region=region, account_id=account_id,
                                    arn=f"arn:{partition_of(region)}:s3:::{bucket}",
                                    issue=f"Training data bucket: access point(s) with a public policy: "
                                          f"{', '.join(points)}",
                                    severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                                    risk="Unauthorized access to model training data",
                                ))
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


def _pinned_accounts(condition) -> List[str]:
    """Accounts a condition pins the caller to. Condition keys are ANDed: when
    aws:PrincipalAccount and aws:PrincipalArn both pin accounts, only the
    accounts in both remain (999999999999 AND arn:...:<own>:... is no one)."""
    from kosty.providers.aws.services.iam.check_cross_account_no_external_id import _condition_accounts
    accounts = _condition_accounts(condition)
    if not isinstance(condition, dict):
        return accounts
    per_key = {}
    for operator, pairs in condition.items():
        if 'not' in str(operator).lower() or not isinstance(pairs, dict):
            continue
        for key, values in pairs.items():
            key = str(key).lower()
            if key not in ('aws:principalaccount', 'aws:principalarn'):
                continue
            values = values if isinstance(values, list) else [values]
            pinned = _condition_accounts({operator: {key: values}})
            if len(pinned) == len(values):   # every value names an account: the key pins
                per_key.setdefault(key, []).append(set(pinned))
    sets = [s for blocks in per_key.values() for s in blocks]
    if not sets:
        return accounts
    # every key that pins accounts restricts the others (PrincipalAccount 999
    # with an ARN list naming 888 and *: only 999)
    common = set.intersection(*sets)
    return [a for a in accounts if a in common]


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
        for account in _pinned_accounts(stmt.get('Condition')):
            if account != account_id and account not in accounts:
                accounts.append(account)
    for value in aws if isinstance(aws, list) else [aws]:
        value = str(value)
        account = value if value.isdigit() else (value.split(':')[4] if value.startswith('arn:') and
                                                 len(value.split(':')) > 4 else '')
        if account and account != account_id and account not in accounts:
            accounts.append(account)
    return accounts
