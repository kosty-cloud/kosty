import fnmatch
import json
import re
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.policy_utils import is_wildcard_principal, restricts_caller
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


def _condition_accounts(condition) -> list:
    """Account ids a trust condition pins the caller to (aws:PrincipalAccount,
    the account field of aws:PrincipalArn), positive operators only."""
    accounts = []
    for operator, pairs in (condition or {}).items():
        op = str(operator).lower()
        if 'not' in op or not isinstance(pairs, dict):
            continue
        for key, values in pairs.items():
            for value in values if isinstance(values, list) else [values]:
                value = str(value)
                if str(key).lower() == 'aws:principalaccount' and value.isdigit() and len(value) == 12:
                    accounts.append(value)
                elif str(key).lower() == 'aws:principalarn':
                    parts = value.split(':')
                    if len(parts) > 4 and parts[4].isdigit() and len(parts[4]) == 12:
                        accounts.append(parts[4])
    return accounts


@register_check(check_id="aws-iam-012", service="IAM", provider="aws", finding_type=FindingType.SECURITY, description="Find cross-account roles without ExternalId and web identity roles any token can assume", region_scope="global")
def check_cross_account_no_external_id(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag roles assumable by external accounts without confused deputy protection."""
    iam = session.client('iam')
    account_id = get_account_id(session)
    findings = []
    try:
        paginator = iam.get_paginator('list_roles')
        for page in paginator.paginate():
            for role in page['Roles']:
                try:
                    doc = role['AssumeRolePolicyDocument']
                    if isinstance(doc, str):
                        doc = json.loads(doc)
                    statements = doc.get('Statement', [])
                    if isinstance(statements, dict):
                        statements = [statements]
                    for stmt in statements:
                        if not isinstance(stmt, dict) or stmt.get('Effect') != 'Allow':
                            continue
                        principal = stmt.get('Principal', {})
                        condition = stmt.get('Condition', {}) or {}
                        if is_wildcard_principal(principal):
                            # Anyone in any AWS account can assume this role
                            # unless a condition pins the caller down.
                            others = [a for a in _condition_accounts(condition) if a != account_id]
                            if restricts_caller(condition) and others and not _has_external_id(condition) \
                                    and not _org_pinned(condition):
                                # Principal "*" pinned to ANOTHER account: the same
                                # confused deputy as Principal arn:aws:iam::<other>:root.
                                findings.append(Finding(
                                    check_id="aws-iam-012", service="IAM",
                                    resource_id=role['RoleName'], region=region, account_id=account_id,
                                    issue="Cross-account role without ExternalId",
                                    severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                                    risk="Confused deputy attack vector", arn=role['Arn'],
                                ))
                                break
                            if not restricts_caller(condition):
                                findings.append(Finding(
                                    check_id="aws-iam-012", service="IAM",
                                    resource_id=role['RoleName'], region=region, account_id=account_id,
                                    issue="Role trust policy allows any AWS principal (Principal: *)",
                                    severity=Severity.CRITICAL, finding_type=FindingType.SECURITY,
                                    risk="Any AWS account can assume this role", arn=role['Arn'],
                                ))
                                break
                            continue
                        web_identity = _open_web_identity(principal, condition) \
                            if _allows_web_identity(stmt) else None
                        if web_identity:
                            # An OIDC / web identity provider: a token of ANY of its users,
                            # repositories or identity pools is accepted unless a condition
                            # names whose token it must be.
                            provider, claims, shared = web_identity
                            findings.append(Finding(
                                check_id="aws-iam-012", service="IAM",
                                resource_id=role['RoleName'], region=region, account_id=account_id,
                                issue=f"Web identity role open to every identity of {provider} "
                                      f"(no condition pins {' / '.join(claims)})",
                                severity=Severity.CRITICAL if shared else Severity.HIGH,
                                finding_type=FindingType.SECURITY,
                                risk=("Anyone with an account on this shared provider (any repository, "
                                      "project or app) can assume this role" if shared else
                                      "Every identity of this provider's tenant (any service account of "
                                      "the cluster, any project of the CircleCI organization, any "
                                      "identity pool of the account) can assume this role"),
                                arn=role['Arn'],
                            ))
                            break
                        if not isinstance(principal, dict) or 'AWS' not in principal:
                            continue
                        aws_p = principal['AWS']
                        if not isinstance(aws_p, list):
                            aws_p = [aws_p]
                        flagged = False
                        for p in aws_p:
                            trusted_account = _principal_account_id(p)
                            if trusted_account and trusted_account != account_id:
                                # ExternalId, or a pinned organization. Other caller
                                # conditions do not stop a confused deputy:
                                # aws:PrincipalAccount = the trusted account is a no-op.
                                if not _has_external_id(condition) and not _org_pinned(condition):
                                    findings.append(Finding(
                                        check_id="aws-iam-012", service="IAM",
                                        resource_id=role['RoleName'], region=region, account_id=account_id,
                                        issue="Cross-account role without ExternalId",
                                        severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                                        risk="Confused deputy attack vector", arn=role['Arn'],
                                    ))
                                    flagged = True
                                break
                        if flagged:
                            break
                except Exception as _exc:
                    handle_check_error(_exc)
                    continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


# A bare 12-digit account ID, or the account field of an IAM/STS ARN
# (arn:<partition>:iam::<account>:... / arn:<partition>:sts::<account>:...).
_BARE_ACCOUNT_RE = re.compile(r'^\d{12}$')
_ARN_ACCOUNT_RE = re.compile(r'^arn:[^:]+:(?:iam|sts)::(\d{12}):')


def _principal_account_id(principal) -> str:
    """Return the account ID an AWS principal belongs to, or '' if it has none.

    Handles both forms the IAM Principal element accepts: the bare account ID
    ("111122223333") and an ARN. Wildcards and unique principal IDs (AROA...)
    carry no account and return ''.
    """
    value = str(principal).strip()
    if _BARE_ACCOUNT_RE.match(value):
        return value
    match = _ARN_ACCOUNT_RE.match(value)
    return match.group(1) if match else ''


def _has_external_id(condition) -> bool:
    """True for a condition requiring a literal sts:ExternalId.

    Only a positive operator with a value that is not a wildcard protects the
    role: ``StringLike sts:ExternalId "*"``, ``Null`` or ``StringNotEquals``
    accept any caller of the trusted account.
    """
    if not isinstance(condition, dict):
        return False
    for operator, block in condition.items():
        op = str(operator).lower()
        if op not in ('stringequals', 'stringequalsignorecase', 'stringlike') or not isinstance(block, dict):
            continue
        for key, values in block.items():
            if str(key).lower() != 'sts:externalid':
                continue
            items = [str(v) for v in (values if isinstance(values, list) else [values])]
            if items and all(v and '*' not in v and '?' not in v for v in items):
                return True
    return False


_ORG_KEYS = ('aws:principalorgid', 'aws:principalorgpaths')


def _org_pinned(condition) -> bool:
    """True when *condition* pins the caller to one organization (or an OU of it)."""
    if not isinstance(condition, dict):
        return False
    org_only = {}
    for operator, pairs in condition.items():
        if isinstance(pairs, dict):
            kept = {k: v for k, v in pairs.items() if str(k).lower() in _ORG_KEYS}
            if kept:
                org_only[operator] = kept
    return bool(org_only) and restricts_caller(org_only)


# --- Web identity federation (sts:AssumeRoleWithWebIdentity) -------------------------------
# The claims naming WHOSE token it is, per provider: the IAM User Guide's "Available keys
# for AWS OIDC federation" and "Identity-provider controls for shared OIDC providers"
# (the tenancy claim IAM requires on a new trust policy; roles created before the control
# are not re-checked), plus the immutable ids AWS recommends for GitHub / GitLab.com.
# _ID: an id compared whole (identity pool, app, repository / organization id): a
# wildcard in it pins nothing. Otherwise a regex the literal head of a StringLike value
# (before its first * or ?) must match: one naming the owner.
_ID = None
_SUBJECT = r'[^/:]+:[^/:]+[/:]'      # <kind>:<owner>/ or <kind>:<owner>: (repo:org/..., organization:org:...)
_OWNER_PATH = r'[^/:]+/'             # <owner>/... (GitHub repository, job_workflow_ref)

# Shared issuers: one issuer for every customer, so an unpinned trust is open to anyone.
_SHARED_WEB_IDENTITY = {
    'accounts.google.com': {'aud': _ID, 'oaud': _ID, 'sub': _ID, 'google/organization_number': _ID},
    'graph.facebook.com': {'app_id': _ID, 'id': _ID},
    'www.amazon.com': {'app_id': _ID, 'user_id': _ID, 'sub': _ID},
    'token.actions.githubusercontent.com': {'sub': _SUBJECT, 'job_workflow_ref': _OWNER_PATH,
                                            'repository': _OWNER_PATH, 'repository_id': _ID,
                                            'repository_owner_id': _ID, 'enterprise_id': _ID},
    'vstoken.actions.githubusercontent.com': {'sub': _SUBJECT},
    'oidc-configuration.audit-log.githubusercontent.com': {'sub': _ID},
    'gitlab.com': {'sub': _SUBJECT, 'namespace_id': _ID, 'project_id': _ID},
    'app.terraform.io': {'sub': _SUBJECT},
    'agent.buildkite.com': {'sub': _SUBJECT},
    'oidc.codefresh.io': {'sub': _SUBJECT},
    'studio.datachain.ai/api': {'sub': _SUBJECT},
    'scalr.io': {'sub': _SUBJECT},
    'tokens.cloud.shisho.dev': {'sub': _SUBJECT},
    'proidc.upbound.io': {'sub': _SUBJECT},
    'api.pulumi.com/oidc': {'aud': _ID},                # the Pulumi organization
    'sandboxes.cloud': {'aud': _ID},
    'oidc.vercel.com': {'aud': _ID},                     # https://vercel.com/<team>
}
# Per-tenant issuers (an EKS cluster, a CircleCI organization): an unpinned trust is open
# to every workload of that tenant. The audience of their tokens (sts.amazonaws.com, the
# organization id) is the same for all of them: only the subject tells them apart.
# Cognito identity pools share one issuer, but STS refuses a token of another account's
# pool to a role without an aud condition (Cognito Developer Guide, "Trust policies for IAM
# roles in Basic (Classic) authentication"): every pool of the account, guests included.
_TENANT_WEB_IDENTITY = (
    (re.compile(r'cognito-identity\.amazonaws\.com'), {'aud': _ID}),   # the identity pool id
    (re.compile(r'oidc\.eks\.[a-z0-9-]+\.amazonaws\.com(?:\.cn)?/id/[^/]+'),
     {'sub': r'system:serviceaccount:[^/:]+:'}),       # a namespace, at least
    (re.compile(r'oidc\.circleci\.com/org/[^/]+'),
     {'sub': r'org/[^/]+/project/[^/]+/', 'oidc.circleci.com/project-id': _ID}),
)


def _web_identity_claims(provider: str):
    """(claims that pin a token, shared issuer?) of *provider*, or None when unknown.

    An unknown (private) issuer is not rated: for one's own IdP, IAM's guide pins the
    application with ``aud``, which the provider's client id list already enforces."""
    host = provider.lower()
    if host in _SHARED_WEB_IDENTITY:
        return _SHARED_WEB_IDENTITY[host], True
    for pattern, claims in _TENANT_WEB_IDENTITY:
        if pattern.fullmatch(host):
            return claims, False
    return None


def _open_web_identity(principal, condition):
    """(provider, its pinning claims, shared?) when *principal* is a web identity provider
    and *condition* pins none of the claims naming whose token it is; None otherwise.

    SAML providers (``arn:...:saml-provider/...``, no known issuer) are not rated: a SAML
    provider is the account's own IdP (its metadata document is the account's), there is no
    shared SAML issuer to open a role to."""
    federated = principal.get('Federated') if isinstance(principal, dict) else None
    for value in federated if isinstance(federated, list) else [federated]:
        value = str(value or '')
        provider = value.split(':oidc-provider/', 1)[1] if ':oidc-provider/' in value else value
        known = _web_identity_claims(provider)
        if known is None:
            continue
        claims, shared = known
        prefix = provider.lower() + ':'
        if not any(_claim_pinned(condition, prefix + claim, head) for claim, head in claims.items()):
            return provider, list(claims), shared
    return None


_PINNING_OPERATORS = ('stringequals', 'stringequalsignorecase', 'stringlike')


def _claim_pinned(condition, key: str, head) -> bool:
    """True when *condition* requires claim *key* to have values naming one owner.

    A positive string operator (ForAnyValue: too; not ...IfExists, not ForAllValues:,
    both true without the claim), every value of it pinning: a literal value, or with
    StringLike a value whose head before the first wildcard matches *head* (``repo:org/*``
    does, ``repo:*`` and ``*`` do not; an id claim takes no wildcard)."""
    if not isinstance(condition, dict):
        return False
    for operator, block in condition.items():
        op = str(operator).lower()
        if op.startswith('foranyvalue:'):
            op = op[len('foranyvalue:'):]
        if op not in _PINNING_OPERATORS or not isinstance(block, dict):
            continue
        for name, values in block.items():
            if str(name).lower() != key:
                continue
            items = [str(v) for v in (values if isinstance(values, list) else [values])]
            if items and all(_value_pins(v, op == 'stringlike', head) for v in items):
                return True
    return False


def _value_pins(value: str, wildcards: bool, head) -> bool:
    literal = re.split(r'[*?]', value)[0] if wildcards else value
    if not literal:
        return False
    if literal == value:
        return True        # no wildcard: one value
    return head is not None and re.match(head, literal) is not None


def _allows_web_identity(stmt) -> bool:
    """True when the statement's actions include sts:AssumeRoleWithWebIdentity (a
    statement allowing only sts:TagSession lets no token in)."""
    if 'Action' not in stmt:
        return True        # NotAction (or no action): not narrowed to other actions
    actions = stmt['Action'] if isinstance(stmt['Action'], list) else [stmt['Action']]
    return any(fnmatch.fnmatchcase('sts:assumerolewithwebidentity', str(a).lower()) for a in actions)
