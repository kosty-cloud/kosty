import json
from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.policy_utils import public_statements, restricts_caller, statements
from kosty.providers.aws.cloudwatch_utils import metric_values
from kosty.providers.aws.pagination import iter_items, iter_pages
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3

# Lambda runtimes past their AWS deprecation date (AWS Lambda "Runtime
# deprecation policy" page, reviewed 2026-12: provided.al2 since 2026-07-31). Update when AWS deprecates more.
DEPRECATED_RUNTIMES = {
    'python2.7', 'python3.6', 'python3.7', 'python3.8', 'python3.9', 'python3.10',
    'nodejs', 'nodejs4.3', 'nodejs4.3-edge', 'nodejs6.10', 'nodejs8.10', 'nodejs10.x',
    'nodejs12.x', 'nodejs14.x', 'nodejs16.x', 'nodejs18.x', 'nodejs20.x',
    'java8',
    'dotnetcore1.0', 'dotnetcore2.0', 'dotnetcore2.1', 'dotnetcore3.1',
    'dotnet5.0', 'dotnet6', 'dotnet7', 'dotnet8',
    'go1.x', 'provided', 'provided.al2',
    'ruby2.5', 'ruby2.7', 'ruby3.2',
}


@register_check(check_id="aws-lambda-001", service="Lambda", provider="aws", finding_type=FindingType.COST, description="Find Lambda functions with 0 invocations")
def check_unused_functions(session: 'boto3.Session', region: str, days=30, **kwargs) -> List[Finding]:
    """Flag functions generating no traffic."""
    lam = session.client('lambda', region_name=region)
    cw = session.client('cloudwatch', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        end = datetime.now(timezone.utc)
        start = end - timedelta(days=days)
        functions = [f for page in lam.get_paginator('list_functions').paginate() for f in page['Functions']
                     # created / redeployed inside the window: too new to call unused
                     if not _changed_since(f.get('LastModified'), start)]
        invocations = metric_values(cw, [(f['FunctionName'], 'AWS/Lambda', 'Invocations',
                                          [{'Name': 'FunctionName', 'Value': f['FunctionName']}]) for f in functions],
                                    start, end, 86400, 'Sum') if functions else {}
        idle = [f for f in functions
                if f['FunctionName'] in invocations   # else unknown (error recorded), not unused
                and sum(invocations[f['FunctionName']]) == 0]
        # A container image function is never Lambda@Edge ("Restrictions on
        # Lambda@Edge"), and a function's package type cannot change (Lambda
        # Developer Guide, "Deploying ... as .zip file archives"). The other
        # restrictions (arm64, VPC, layers, environment variables) are read on
        # $LATEST, not on the version CloudFront runs: they prove nothing.
        maybe_edge = [f for f in idle if region == 'us-east-1' and f.get('PackageType') != 'Image']
        edge = _edge_functions(session) if maybe_edge else set()
        for func in idle:
            try:
                # A Lambda@Edge function publishes its metrics in the Region
                # closest to where it ran, not under its own name in us-east-1
                # (CloudFront Developer Guide, "Test and debug Lambda@Edge
                # functions"): 0 here says nothing. None: CloudFront unreadable
                # (error recorded), any function that may be one is skipped.
                if func in maybe_edge and (edge is None or func['FunctionArn'] in edge):
                    continue
                findings.append(Finding(
                    check_id="aws-lambda-001", service="Lambda",
                    resource_id=func['FunctionName'], region=region, account_id=account_id,
                    issue=f"0 invocations in {days} days",
                    severity=Severity.LOW, finding_type=FindingType.COST,
                    risk="Dead code — potential security surface with no business value",
                    arn=func['FunctionArn'],
                ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


# lambda-002 reads the policies of this many most recent published versions
# of each function, and of the versions its aliases route to (every version
# with --deep)
RECENT_VERSIONS = 10


@register_check(check_id="aws-lambda-002", service="Lambda", provider="aws", finding_type=FindingType.SECURITY, description="Find publicly accessible Lambda functions")
def check_public_functions(session: 'boto3.Session', region: str, deep=False, **kwargs) -> List[Finding]:
    """Flag functions with resource policies allowing wildcard principals."""
    lam = session.client('lambda', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        paginator = lam.get_paginator('list_functions')
        for page in paginator.paginate():
            for func in page['Functions']:
                # The unqualified function and each alias have their own
                # resource policy: GetPolicy without Qualifier only reads the
                # first, so a public policy on alias "prod" was missed.
                targets = [(func['FunctionName'], None, func['FunctionArn'])]
                aliased = set()   # versions an alias routes to: always read
                try:
                    for alias in iter_items(lam, 'list_aliases', 'Aliases', FunctionName=func['FunctionName']):
                        targets.append((f"{func['FunctionName']}:{alias['Name']}", alias['Name'],
                                        alias.get('AliasArn', func['FunctionArn'])))
                        aliased.add(str(alias.get('FunctionVersion', '')))
                        aliased.update(str(v) for v in
                                       ((alias.get('RoutingConfig') or {}).get('AdditionalVersionWeights') or {}))
                except Exception as _exc:
                    handle_check_error(_exc)
                try:
                    # each published version has its own policy too
                    # (add-permission --qualifier 3); $LATEST is the unqualified one.
                    # One GetPolicy per version: the most recent ones only, every
                    # version with --deep (a CI publishing on each deploy has hundreds)
                    versions = [v for v in iter_items(lam, 'list_versions_by_function', 'Versions',
                                                      FunctionName=func['FunctionName'])
                                if str(v.get('Version', '')).isdigit()]
                    versions.sort(key=lambda v: int(v['Version']))
                    if not deep:
                        recent = {v['Version'] for v in versions[-RECENT_VERSIONS:]}
                        versions = [v for v in versions if v['Version'] in recent or v['Version'] in aliased]
                    targets += [(f"{func['FunctionName']}:{v['Version']}", v['Version'],
                                 v.get('FunctionArn', func['FunctionArn'])) for v in versions]
                except Exception as _exc:
                    handle_check_error(_exc)
                for resource_id, qualifier, arn in targets:
                    try:
                        params = {'FunctionName': func['FunctionName']}
                        if qualifier:
                            params['Qualifier'] = qualifier
                        policy = json.loads(lam.get_policy(**params).get('Policy') or '{}')
                        # Public = Allow open to every principal without a
                        # condition pinning the caller (SourceAccount/SourceArn/
                        # PrincipalOrgID...).
                        s3_unpinned = _s3_without_source_account(policy)
                        if s3_unpinned and not public_statements(policy):
                            findings.append(Finding(
                                check_id="aws-lambda-002", service="Lambda",
                                resource_id=resource_id, region=region, account_id=account_id,
                                issue="S3 may invoke it without aws:SourceAccount" + (
                                    (f" (version {qualifier})" if qualifier.isdigit() else f" (alias {qualifier})")
                                    if qualifier else ""),
                                severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                                risk=("A bucket ARN names no account: a bucket of that name in another account"
                                      " could invoke it (Security Hub Lambda.1)"),
                                arn=arn,
                            ))
                        if public_statements(policy):
                            findings.append(Finding(
                                check_id="aws-lambda-002", service="Lambda",
                                resource_id=resource_id, region=region, account_id=account_id,
                                issue="Publicly accessible function" + (
                                    (f" (version {qualifier})" if qualifier.isdigit() else f" (alias {qualifier})")
                                    if qualifier else ""),
                                severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                                risk="Anyone can invoke this function",
                                arn=arn,
                            ))
                    except lam.exceptions.ResourceNotFoundException:
                        continue
                    except Exception as _exc:
                        handle_check_error(_exc)
                        continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


@register_check(check_id="aws-lambda-003", service="Lambda", provider="aws", finding_type=FindingType.SECURITY, description="Find functions using outdated runtimes")
def check_outdated_runtime(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag functions on EOL runtimes missing security patches."""
    lam = session.client('lambda', region_name=region)
    account_id = get_account_id(session)
    findings = []
    outdated = DEPRECATED_RUNTIMES
    try:
        paginator = lam.get_paginator('list_functions')
        for page in paginator.paginate():
            for func in page['Functions']:
                if func.get('Runtime', '') in outdated:
                    findings.append(Finding(
                        check_id="aws-lambda-003", service="Lambda",
                        resource_id=func['FunctionName'], region=region, account_id=account_id,
                        issue=f"Outdated runtime: {func['Runtime']}",
                        severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                        risk="EOL runtime — no security patches",
                        arn=func['FunctionArn'],
                    ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def _edge_functions(session):
    """The (unqualified) ARNs of the functions a CloudFront distribution of the
    account runs as Lambda@Edge, or None when the distributions cannot be read
    (error recorded). A Lambda@Edge function is in us-east-1, owned by the
    distribution's account, and associated by a numbered version ARN
    (CloudFront Developer Guide, "Restrictions on edge functions"), in the
    default cache behavior or another one."""
    try:
        arns = set()
        for page in iter_pages(session.client('cloudfront'), 'list_distributions'):
            for dist in (page.get('DistributionList') or {}).get('Items') or []:
                behaviors = [dist.get('DefaultCacheBehavior') or {}] + list(
                    (dist.get('CacheBehaviors') or {}).get('Items') or [])
                for behavior in behaviors:
                    for assoc in (behavior.get('LambdaFunctionAssociations') or {}).get('Items') or []:
                        # arn:aws:lambda:us-east-1:123456789012:function:name:3
                        arns.add(':'.join(str(assoc.get('LambdaFunctionARN', '')).split(':')[:7]))
        return arns
    except Exception as _exc:
        handle_check_error(_exc)
        return None


def _changed_since(last_modified, start):
    """True when Lambda's LastModified ('2025-01-02T03:04:05.000+0000') is after *start*."""
    if not last_modified:
        return False
    try:
        return datetime.strptime(last_modified, '%Y-%m-%dT%H:%M:%S.%f%z') > start
    except ValueError:
        return False


def _s3_without_source_account(policy) -> bool:
    """An Allow to the S3 service principal not pinned by aws:SourceAccount (or
    the legacy aws:SourceOwner) to an account: S3 bucket ARNs carry no account.
    The constraint is read, not just the key's name (StringNotEquals, Null,
    wildcards or variables pin nothing); ...IfExists counts as the plain
    operator, S3 always sends the key."""
    for stmt in statements(policy):
        if not isinstance(stmt, dict) or stmt.get('Effect') != 'Allow':
            continue
        principal = stmt.get('Principal')
        services = principal.get('Service', []) if isinstance(principal, dict) else []
        services = services if isinstance(services, list) else [services]
        if 's3.amazonaws.com' not in [str(s).lower() for s in services]:
            continue
        condition = stmt.get('Condition')
        condition = condition if isinstance(condition, dict) else {}   # malformed: pins nothing
        blocks = []   # each operator block on its own: conditions are ANDed
        for operator, pairs in condition.items():
            if not isinstance(pairs, dict):
                continue
            source = {k: v for k, v in pairs.items() if str(k).lower() in ('aws:sourceaccount', 'aws:sourceowner')}
            if source:
                op = str(operator)
                op = op[:-len('IfExists')] if op.lower().endswith('ifexists') else op
                blocks.append({op: source})
        if not any(restricts_caller(block) for block in blocks):
            return True
    return False
