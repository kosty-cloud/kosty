"""Regression tests for lot 138 (3.13.1): audit 34 security findings — iam-012 reads web
identity (OIDC) trust policies, EKS public access CIDRs that cover the internet together,
and EC2 public addresses on a secondary interface or a secondary private IP."""
import json
from datetime import datetime, timezone

import pytest

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS


def _quietly(call):
    """Run *call* as the engine does; it must contain no error (a crash swallowed by
    handle_check_error would hide a resource)."""
    from kosty.providers.aws.error_utils import collect_contained_errors
    with collect_contained_errors('lot138', 'us-east-1') as errors:
        result = call()
    assert list(errors.messages) == []
    return result

# ==========================================================================
# 1. iam-012: web identity trust that does not say whose token it must be
# ==========================================================================
GITHUB = 'token.actions.githubusercontent.com'
EKS = 'oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE'
CIRCLECI = 'oidc.circleci.com/org/0d1e2f3a-aaaa-bbbb-cccc-1234567890ab'
SENTINEL = 'sts.windows.net/33e01921-4d64-4f8c-a055-5bdaffd5e33d'
SENTINEL_SESSION = 'MicrosoftSentinel_0d1e2f3a-aaaa-bbbb-cccc-1234567890ab'
GH_ENTERPRISE = f'{GITHUB}/my-enterprise'
TURBONOMIC = 'rh-oidc.s3.us-east-1.amazonaws.com/24jrf12m5dj7ljlfb4ta2frhrcoadm26'


def _role(name, *statements):
    return {
        "Path": "/", "RoleName": name, "RoleId": "AROA" + name.upper().replace("-", "").ljust(16, "X")[:16],
        "Arn": f"arn:aws:iam::{ACCOUNT_ID}:role/{name}",
        "CreateDate": datetime(2025, 1, 1, tzinfo=timezone.utc),
        "AssumeRolePolicyDocument": json.dumps({"Version": "2012-10-17", "Statement": list(statements)}),
    }


def _oidc(provider, condition=None, arn=True, partition='aws'):
    federated = f"arn:{partition}:iam::{ACCOUNT_ID}:oidc-provider/{provider}" if arn else provider
    stmt = {"Effect": "Allow", "Principal": {"Federated": federated},
            "Action": "sts:AssumeRoleWithWebIdentity"}
    if condition is not None:
        stmt["Condition"] = condition
    return stmt


def _iam012(*roles):
    from kosty.providers.aws.services.iam.check_cross_account_no_external_id import \
        check_cross_account_no_external_id
    aws = StubbedAWS()
    aws.stub('iam').add_response('list_roles', {'Roles': list(roles), 'IsTruncated': False})
    with aws:
        return _quietly(lambda: check_cross_account_no_external_id(session=aws.session, region=aws.region))


def _rated(statement):
    """The severity iam-012 gives a role with this one trust statement (None: no finding)."""
    findings = _iam012(_role('r', statement))
    assert len(findings) <= 1
    return findings[0].severity.value if findings else None


GH_AUD = {"StringEquals": {f"{GITHUB}:aud": "sts.amazonaws.com"}}

# (case, statement, severity): every trust here lets a token the account does not control in.
OPEN = [
    # GitHub: "repo:*" passes IAM's identity-provider control (not solely a wildcard) and
    # still matches any repository of any owner; a role created before the control may
    # have no sub at all (the control is not re-applied to existing roles).
    ('github sub repo:*', _oidc(GITHUB, dict(GH_AUD, StringLike={f"{GITHUB}:sub": "repo:*"})), 'critical'),
    ('github aud only', _oidc(GITHUB, GH_AUD), 'critical'),
    ('github no condition', _oidc(GITHUB), 'critical'),
    ('github owner prefix without /', _oidc(GITHUB, {"StringLike": {f"{GITHUB}:sub": "repo:my-org*"}}), 'critical'),
    ('github one open value among pinned ones',
     _oidc(GITHUB, {"StringLike": {f"{GITHUB}:sub": ["repo:my-org/app:*", "repo:*"]}}), 'critical'),
    ('github sub IfExists', _oidc(GITHUB, {"StringLikeIfExists": {f"{GITHUB}:sub": "repo:my-org/*"}}), 'critical'),
    ('github sub ForAllValues', _oidc(GITHUB, {"ForAllValues:StringLike": {f"{GITHUB}:sub": "repo:my-org/*"}}),
     'critical'),
    ('github sub negated', _oidc(GITHUB, {"StringNotLike": {f"{GITHUB}:sub": "repo:evil/*"}}), 'critical'),
    ('github repository_owner_id wildcard', _oidc(GITHUB, {"StringLike": {f"{GITHUB}:repository_owner_id": "12*"}}),
     'critical'),
    ('github repository wildcard owner', _oidc(GITHUB, {"StringLike": {f"{GITHUB}:repository": "*/infra"}}),
     'critical'),
    # GitLab: a job chooses its own ID token's aud, so aud pins nothing
    ('gitlab aud only', _oidc('gitlab.com', {"StringEquals": {"gitlab.com:aud": "https://gitlab.com"}}), 'critical'),
    ('gitlab project_path:*', _oidc('gitlab.com', {"StringLike": {"gitlab.com:sub": "project_path:*"}}), 'critical'),
    ('terraform organization:*', _oidc('app.terraform.io', {
        "StringEquals": {"app.terraform.io:aud": "aws.workload.identity"},
        "StringLike": {"app.terraform.io:sub": "organization:*"}}), 'critical'),
    ('buildkite aud only', _oidc('agent.buildkite.com', {"StringEquals": {"agent.buildkite.com:aud": "sts.amazonaws.com"}}),
     'critical'),
    ('pulumi no aud', _oidc('api.pulumi.com/oidc'), 'critical'),
    # Cognito identity pools: without aud = the pool id, an identity (a guest too) of any pool
    # of the account; STS refuses another account's pool to a role without aud: HIGH
    ('cognito amr only', _oidc('cognito-identity.amazonaws.com', {
        "ForAnyValue:StringLike": {"cognito-identity.amazonaws.com:amr": "unauthenticated"}}, arn=False), 'high'),
    ('cognito pool wildcard', _oidc('cognito-identity.amazonaws.com', {
        "StringLike": {"cognito-identity.amazonaws.com:aud": "us-east-1:*"}}, arn=False), 'high'),
    # the actions: any form that includes AssumeRoleWithWebIdentity
    ('github sts:* action', dict(_oidc(GITHUB, GH_AUD), Action=["sts:TagSession", "sts:*"]), 'critical'),
    ('github NotAction', {k: v for k, v in dict(_oidc(GITHUB, GH_AUD), NotAction="iam:*").items() if k != 'Action'},
     'critical'),
    ('github action case', dict(_oidc(GITHUB, GH_AUD), Action="STS:AssumeRoleWithWebIdentity"), 'critical'),
    # heads that name no owner
    ('github sub without kind', _oidc(GITHUB, {"StringLike": {f"{GITHUB}:sub": ":my-org/*"}}), 'critical'),
    ('github sub empty owner', _oidc(GITHUB, {"StringLike": {f"{GITHUB}:sub": "repo:/*"}}), 'critical'),
    ('github repository empty owner', _oidc(GITHUB, {"StringLike": {f"{GITHUB}:repository": "/*"}}), 'critical'),
    ('irsa empty namespace', _oidc(EKS, {"StringLike": {f"{EKS}:sub": "system:serviceaccount::*"}}), 'high'),
    ('circleci empty org', _oidc(CIRCLECI, {"StringLike": {f"{CIRCLECI}:sub": "org//project/p/*"}}), 'high'),
    ('circleci empty project', _oidc(CIRCLECI, {"StringLike": {f"{CIRCLECI}:sub": "org/o/project//*"}}), 'high'),
    # provider names are case-insensitive
    ('github provider case', _oidc('Token.Actions.GitHubUserContent.com'), 'critical'),
    ('google no aud', _oidc('accounts.google.com', arn=False), 'critical'),
    ('facebook no app_id', _oidc('graph.facebook.com', arn=False), 'critical'),
    ('amazon app_id wildcard', _oidc('www.amazon.com', {"StringLike": {"www.amazon.com:app_id": "*"}}, arn=False),
     'critical'),
    # per-tenant issuers: every workload of the cluster / CircleCI organization
    ('irsa aud only', _oidc(EKS, {"StringEquals": {f"{EKS}:aud": "sts.amazonaws.com"}}), 'high'),
    ('irsa any service account', _oidc(EKS, {"StringLike": {f"{EKS}:sub": "system:serviceaccount:*"}}), 'high'),
    ('circleci aud only', _oidc(CIRCLECI, {"StringEquals": {f"{CIRCLECI}:aud": "0d1e2f3a-aaaa-bbbb-cccc-1234567890ab"}}),
     'high'),
    ('circleci any project', _oidc(CIRCLECI, {"StringLike": {f"{CIRCLECI}:sub": "org/0d1e2f3a/project/*"}}), 'high'),
    # review of lot 138: GitHub subjects whose head names no owner (customized templates)
    ('github sub environment head', _oidc(GITHUB, {"StringLike": {f"{GITHUB}:sub": "environment:prod*"}}), 'critical'),
    ('github sub environment value', _oidc(GITHUB, {"StringLike": {f"{GITHUB}:sub": "environment:prod:*"}}),
     'critical'),
    ('github sub ref head', _oidc(GITHUB, {"StringLike": {f"{GITHUB}:sub": "ref:refs/heads/main:*"}}), 'critical'),
    ('pulumi sub any org', _oidc('api.pulumi.com/oidc', {"StringLike": {"api.pulumi.com/oidc:sub": "pulumi:deploy:org:*"}}),
     'critical'),
    ('vercel sub any owner', _oidc('oidc.vercel.com', {"StringLike": {"oidc.vercel.com:sub": "owner:*"}}), 'critical'),
    # Microsoft Sentinel: one issuer for every customer, the workspace is the session name
    ('sentinel no condition', _oidc(SENTINEL), 'critical'),
    ('sentinel trailing slash', _oidc(SENTINEL + '/'), 'critical'),
    ('sentinel any workspace', _oidc(SENTINEL, {"StringLike": {"sts:RoleSessionName": "MicrosoftSentinel_*"}}),
     'critical'),
    ('sentinel partial workspace', _oidc(SENTINEL, {"StringLike": {"sts:RoleSessionName": "MicrosoftSentinel_0d1e*"}}),
     'critical'),
    ('sentinel session negated', _oidc(SENTINEL, {"StringNotEquals": {"sts:RoleSessionName": SENTINEL_SESSION}}),
     'critical'),
    ('sentinel issuer-prefixed key is no session name',
     _oidc(SENTINEL, {"StringEquals": {f"{SENTINEL}:sts:RoleSessionName": SENTINEL_SESSION}}), 'critical'),
    ('sentinel workspace id cut short', _oidc(SENTINEL, {"StringLike": {
        "sts:RoleSessionName": "MicrosoftSentinel_0d1e2f3a-aaaa-bbbb-cccc-*"}}), 'critical'),
    ('sentinel id without the MicrosoftSentinel_ form', _oidc(SENTINEL, {"StringLike": {
        "sts:RoleSessionName": "0d1e2f3a-aaaa-bbbb-cccc-1234567890ab*"}}), 'critical'),
    ('gitlab sub owner without separator', _oidc('gitlab.com', {"StringLike": {"gitlab.com:sub": "project_path:grp*"}}),
     'critical'),
    ('github repository owner prefix without /', _oidc(GITHUB, {"StringLike": {f"{GITHUB}:repository": "my-org*"}}),
     'critical'),
    ('irsa aws-cn aud only', _oidc('oidc.eks.cn-north-1.amazonaws.com.cn/id/ABC', {"StringEquals": {
        "oidc.eks.cn-north-1.amazonaws.com.cn/id/abc:aud": "sts.amazonaws.com"}}, partition='aws-cn'), 'high'),
    # round 2 review: a whole GitHub subject naming no owner pins nothing either (any
    # organization can customize its subject to environment:production)
    ('github sub literal environment', _oidc(GITHUB, {"StringEquals": {f"{GITHUB}:sub": "environment:production"}}),
     'critical'),
    ('github sub literal repo property', _oidc(GITHUB, {"StringEquals": {
        f"{GITHUB}:sub": "repo_property_workspace_id:ws-abc123"}}), 'critical'),
    ('github sub literal ref', _oidc(GITHUB, {"StringEquals": {f"{GITHUB}:sub": "ref:refs/heads/main"}}), 'critical'),
    ('github sub literal no owner claim anywhere', _oidc(GITHUB, {"StringEquals": {
        f"{GITHUB}:sub": "environment:production:ref:refs/heads/main"}}), 'critical'),
    ('github sub literal owner kind empty', _oidc(GITHUB, {"StringEquals": {
        f"{GITHUB}:sub": "environment:prod:repository_owner:"}}), 'critical'),
    # round 4 review: an environment / property value that is itself a kind word
    ('github sub literal environment named repo', _oidc(GITHUB, {"StringEquals": {
        f"{GITHUB}:sub": "environment:repo:ref:refs/heads/main"}}), 'critical'),
    ('github sub literal environment named job_workflow_ref', _oidc(GITHUB, {"StringEquals": {
        f"{GITHUB}:sub": "environment:job_workflow_ref:ref:refs/heads/main"}}), 'critical'),
    ('github sub literal property value repo', _oidc(GITHUB, {"StringEquals": {
        f"{GITHUB}:sub": "repo_property_kind:repo:ref:refs/heads/main"}}), 'critical'),
    ('github sub literal escaped colon in a value', _oidc(GITHUB, {"StringEquals": {
        f"{GITHUB}:sub": "environment:x%253Arepo%253Aocto:ref:refs/heads/main"}}), 'critical'),
    ('github sub literal repo with no owner', _oidc(GITHUB, {"StringEquals": {f"{GITHUB}:sub": "repo:/app"}}),
     'critical'),
    ('github sub literal immutable form with no owner name', _oidc(GITHUB, {"StringEquals": {
        f"{GITHUB}:sub": "repo:@123/app@456"}}), 'critical'),
    ('github sub literal ending on an owner key', _oidc(GITHUB, {"StringEquals": {
        f"{GITHUB}:sub": "environment:prod:repository_owner"}}), 'critical'),
    ('github sub upper-case kind StringEquals (case-sensitive)', _oidc(GITHUB, {"StringEquals": {
        f"{GITHUB}:sub": "Repo:octo-org/octo-repo"}}), 'critical'),
    ('github sub literal one bad value of two', _oidc(GITHUB, {"StringEquals": {
        f"{GITHUB}:sub": ["repo:my-org/app:ref:refs/heads/main", "environment:production"]}}), 'critical'),
    ('github enterprise sub literal environment', _oidc(GH_ENTERPRISE, {"StringEquals": {
        f"{GH_ENTERPRISE}:sub": "environment:production"}}), 'high'),
    # an enterprise's own issuer: enterprise_id is the same in all its tokens
    ('github enterprise issuer enterprise_id only', _oidc(GH_ENTERPRISE, {"StringEquals": {
        f"{GH_ENTERPRISE}:enterprise_id": "1234"}}), 'high'),
    ('github enterprise issuer trailing slash', _oidc(GH_ENTERPRISE + '/'), 'high'),
    ('pulumi org prefix without :', _oidc('api.pulumi.com/oidc', {"StringLike": {
        "api.pulumi.com/oidc:sub": "pulumi:deploy:org:acme*"}}), 'critical'),
    ('vercel owner prefix without :', _oidc('oidc.vercel.com', {"StringLike": {"oidc.vercel.com:sub": "owner:acme*"}}),
     'critical'),
    ('sentinel last GUID group cut short', _oidc(SENTINEL, {"StringLike": {
        "sts:RoleSessionName": SENTINEL_SESSION[:-1] + "*"}}), 'critical'),
    ('github no action element', {k: v for k, v in _oidc(GITHUB).items() if k != 'Action'}, 'critical'),
    ('turbonomic no sub', _oidc(TURBONOMIC), 'critical'),
    ('turbonomic sub wildcard', _oidc(TURBONOMIC, {"StringLike": {f"{TURBONOMIC}:sub": "system:serviceaccount:*"}}),
     'critical'),
    # a GitHub Enterprise Cloud issuer of its own: every repository of the enterprise
    ('github enterprise issuer', _oidc(GH_ENTERPRISE), 'high'),
    ('github enterprise issuer repo:*', _oidc(GH_ENTERPRISE, {"StringLike": {f"{GH_ENTERPRISE}:sub": "repo:*"}}), 'high'),
    # NotAction leaving the action allowed
    ('github NotAction other sts action', {k: v for k, v in dict(_oidc(GITHUB), NotAction=["sts:TagSession"]).items()
                                           if k != 'Action'}, 'critical'),
]

PINNED = [
    ('github repo:org/*', _oidc(GITHUB, dict(GH_AUD, StringLike={f"{GITHUB}:sub": "repo:my-org/*"}))),
    ('github repo:org/repo:ref', _oidc(GITHUB, {"StringEquals": {f"{GITHUB}:sub": "repo:my-org/app:ref:refs/heads/main"}})),
    ('github custom sub template', _oidc(GITHUB, {"StringLike": {f"{GITHUB}:sub": "repository_owner_id:123:*"}})),
    ('github immutable ids (IAM guide example)', _oidc(GITHUB, dict(GH_AUD, StringEquals={
        f"{GITHUB}:aud": "sts.amazonaws.com", f"{GITHUB}:repository_owner_id": "123456",
        f"{GITHUB}:repository_id": "1296269"}))),
    ('github job_workflow_ref', _oidc(GITHUB, {"StringLike": {f"{GITHUB}:job_workflow_ref": "my-org/ci/*"}})),
    ('github ForAnyValue', _oidc(GITHUB, {"ForAnyValue:StringLike": {f"{GITHUB}:sub": "repo:my-org/*"}})),
    ('github key case', _oidc(GITHUB, {"stringlike": {f"{GITHUB.upper()}:SUB": "repo:my-org/*"}})),
    ('github sub IgnoreCase', _oidc(GITHUB, {"StringEqualsIgnoreCase": {f"{GITHUB}:sub": "repo:my-org/app:*"}})),
    ('gitlab namespace_id', _oidc('gitlab.com', {"StringEquals": {"gitlab.com:namespace_id": "12345"}})),
    ('gitlab project path', _oidc('gitlab.com', {"StringLike": {"gitlab.com:sub": "project_path:grp/app:*"}})),
    ('terraform organization', _oidc('app.terraform.io', {"StringLike": {"app.terraform.io:sub": "organization:acme:*"}})),
    ('cognito pool (IAM guide example)', _oidc('cognito-identity.amazonaws.com', {
        "StringEquals": {"cognito-identity.amazonaws.com:aud": "us-east-2:12345678-abcd-abcd-abcd-123456"},
        "ForAnyValue:StringLike": {"cognito-identity.amazonaws.com:amr": "unauthenticated"}}, arn=False)),
    ('google aud', _oidc('accounts.google.com', {"StringEquals": {"accounts.google.com:aud": "666777888999000"}}, arn=False)),
    ('facebook app_id', _oidc('graph.facebook.com', {"StringEquals": {"graph.facebook.com:app_id": "111222333444555"}},
                              arn=False)),
    ('amazon app_id', _oidc('www.amazon.com', {"StringEquals": {"www.amazon.com:app_id": "amzn1.application-oa2-123456"}},
                            arn=False)),
    ('irsa one service account (EKS guide)', _oidc(EKS, {"StringEquals": {
        f"{EKS}:sub": "system:serviceaccount:default:my-service-account", f"{EKS}:aud": "sts.amazonaws.com"}})),
    ('irsa one namespace (EKS guide StringLike)', _oidc(EKS, {"StringLike": {f"{EKS}:sub": "system:serviceaccount:ns:*"}})),
    ('irsa aws-cn', _oidc('oidc.eks.cn-north-1.amazonaws.com.cn/id/ABC', {"StringEquals": {
        "oidc.eks.cn-north-1.amazonaws.com.cn/id/abc:sub": "system:serviceaccount:ns:app"}}, partition='aws-cn')),
    ('circleci project-id (IAM guide example)', _oidc(CIRCLECI, {"StringEquals": {
        f"{CIRCLECI}:oidc.circleci.com/project-id": "76543210-ba98-fedc-3210-edcba0987654"}})),
    ('circleci project sub', _oidc(CIRCLECI, {"StringLike": {f"{CIRCLECI}:sub": "org/0d1e2f3a/project/76543210/user/*"}})),
    # an unknown issuer is the account's own IdP: aud (the client id list) is IAM's pin for it
    ('private okta issuer', _oidc('acme.okta.com/oauth2/default', {"StringEquals": {"acme.okta.com/oauth2/default:aud": "app"}})),
    ('private issuer no condition', _oidc('idp.example.com')),
    # SAML: the account's own IdP, no shared SAML issuer
    ('saml', {"Effect": "Allow", "Principal": {"Federated": f"arn:aws:iam::{ACCOUNT_ID}:saml-provider/Okta"},
              "Action": "sts:AssumeRoleWithSAML",
              "Condition": {"StringEquals": {"SAML:aud": "https://signin.aws.amazon.com/saml"}}}),
    ('deny statement', dict(_oidc(GITHUB), Effect='Deny')),
    # review of lot 138: NotAction excluding the web identity action allows no token
    ('NotAction excludes web identity', {k: v for k, v in dict(
        _oidc(GITHUB), NotAction="sts:AssumeRoleWithWebIdentity").items() if k != 'Action'}),
    ('NotAction sts:* list', {k: v for k, v in dict(
        _oidc(GITHUB), NotAction=["iam:*", "STS:*"]).items() if k != 'Action'}),
    ('bracket in the action is literal (IAM has no [] class)',
     dict(_oidc(GITHUB), Action="sts:AssumeRoleWith[W]ebIdentity")),
    ('StringEqualsIgnoreCase takes no wildcard', _oidc(GITHUB, {"StringEqualsIgnoreCase": {f"{GITHUB}:sub": "repo:*"}})),
    ('github sub literal default form', _oidc(GITHUB, {"StringEquals": {
        f"{GITHUB}:sub": "repo:my-org/app:environment:production"}})),
    ('github sub literal owner id only', _oidc(GITHUB, {"StringEquals": {f"{GITHUB}:sub": "repository_owner_id:123"}})),
    ('github sub literal job_workflow_ref', _oidc(GITHUB, {"StringEquals": {
        f"{GITHUB}:sub": "job_workflow_ref:my-org/ci/.github/workflows/d.yml@refs/heads/main"}})),
    # round 3 review: the owner's claim after another one (include_claim_keys order; a ':'
    # inside a value is sent as %3A), GitHub's own example
    ('github sub literal owner after environment', _oidc(GITHUB, {"StringEquals": {
        f"{GITHUB}:sub": "environment:production%253Aeastus:repository_owner:octo-org"}})),   # IAM returns %3A URL-encoded
    ('github sub literal repo after context', _oidc(GITHUB, {"StringEquals": {
        f"{GITHUB}:sub": "ref:refs/heads/main:repo:octo-org/octo-repo"}})),
    ('github sub literal repo after actor', _oidc(GITHUB, {"StringEquals": {
        f"{GITHUB}:sub": "actor:octocat:repo:octo-org/octo-repo"}})),
    ('github sub literal pull_request then owner', _oidc(GITHUB, {"StringEquals": {
        f"{GITHUB}:sub": "pull_request:repository_owner:octo-org"}})),
    ('github sub literal default pull_request', _oidc(GITHUB, {"StringEquals": {
        f"{GITHUB}:sub": "repo:octo-org/octo-repo:pull_request"}})),
    ('github sub IgnoreCase upper-case kind', _oidc(GITHUB, {"StringEqualsIgnoreCase": {
        f"{GITHUB}:sub": "Repo:octo-org/octo-repo:ref:refs/heads/main"}})),
    ('github immutable subject owner@', _oidc(GITHUB, {"StringLike": {f"{GITHUB}:sub": "repo:octo-org@*"}})),
    ('github immutable subject literal', _oidc(GITHUB, {"StringEquals": {
        f"{GITHUB}:sub": "repo:octo-org@123/app@456:ref:refs/heads/main"}})),
    ('github enterprise repository_owner_id', _oidc(GH_ENTERPRISE, {"StringEquals": {
        f"{GH_ENTERPRISE}:repository_owner_id": "123"}})),
    ('sentinel upper-case workspace id', _oidc(SENTINEL, {"StringLike": {
        "sts:RoleSessionName": SENTINEL_SESSION.upper().replace('MICROSOFTSENTINEL', 'MicrosoftSentinel') + "*"}})),
    ('unclosed bracket in the action is literal', dict(_oidc(GITHUB), Action="sts:AssumeRoleWith[WebIdentity")),
    ('unknown deeper GitHub issuer path', _oidc(f'{GITHUB}/my-enterprise/extra')),
    ('NotAction wildcard', {k: v for k, v in dict(_oidc(GITHUB), NotAction="sts:AssumeRoleWith*").items()
                            if k != 'Action'}),
    # roles made before IAM's control: a subject naming the organization / team
    ('pulumi sub org (deployments)', _oidc('api.pulumi.com/oidc', {
        "StringLike": {"api.pulumi.com/oidc:sub": "pulumi:deploy:org:acme:project:*"}})),
    ('pulumi sub org (environments)', _oidc('api.pulumi.com/oidc', {
        "StringLike": {"api.pulumi.com/oidc:sub": "pulumi:environments:org:acme:*"}})),
    ('vercel sub owner', _oidc('oidc.vercel.com', {"StringLike": {"oidc.vercel.com:sub": "owner:acme:*"}})),
    ('sentinel workspace (Microsoft guide)', _oidc(SENTINEL, {"StringEquals": {
        f"{SENTINEL}:aud": "api://1462b192-27f7-4cb9-8523-0f4ecb54b47e", "sts:RoleSessionName": SENTINEL_SESSION}})),
    ('sentinel workspace trailing slash', _oidc(SENTINEL + '/', {
        "StringLike": {"STS:RoleSessionName": SENTINEL_SESSION + "*"}})),
    ('turbonomic sub', _oidc(TURBONOMIC, {"StringEquals": {f"{TURBONOMIC}:sub": "system:serviceaccount:turbo:t8c"}})),
    ('github enterprise repo:org/*', _oidc(GH_ENTERPRISE, {"StringLike": {f"{GH_ENTERPRISE}:sub": "repo:my-org/*"}})),
    ('github custom sub repository_id', _oidc(GITHUB, {"StringLike": {f"{GITHUB}:sub": "repository_id:42:*"}})),
    ('github custom sub repository', _oidc(GITHUB, {"StringLike": {f"{GITHUB}:sub": "repository:my-org/app:*"}})),
    ('github custom sub repository_owner', _oidc(GITHUB, {"StringLike": {f"{GITHUB}:sub": "repository_owner:my-org:*"}})),
    ('github custom sub job_workflow_ref', _oidc(GITHUB, {"StringLike": {
        f"{GITHUB}:sub": "job_workflow_ref:my-org/ci/.github/workflows/deploy.yml@*"}})),
    ('issuer with trailing slash key', _oidc(GITHUB + '/', {"StringLike": {f"{GITHUB}/:sub": "repo:my-org/*"}})),
    ('tag session only', dict(_oidc(GITHUB), Action=["sts:TagSession", "sts:SetSourceIdentity"])),
]


@pytest.mark.parametrize('case, statement, severity', OPEN, ids=[c[0] for c in OPEN])
def test_open_web_identity_trust_is_reported(case, statement, severity):
    """Bug: iam-012 never read Principal.Federated: a GitHub Actions role trusting `repo:*`,
    a GitLab role on aud only, a Cognito role conditioned on amr only were assumable by any
    identity of the provider, and nothing was reported."""
    assert _rated(statement) == severity


@pytest.mark.parametrize('case, statement', PINNED, ids=[c[0] for c in PINNED])
def test_pinned_web_identity_trust_stays_quiet(case, statement):
    assert _rated(statement) is None


def test_web_identity_finding_text_names_provider_and_claims():
    finding, = _iam012(_role('gha', _oidc(GITHUB, GH_AUD)))
    assert finding.resource_id == 'gha' and finding.arn.endswith(':role/gha')
    assert finding.check_id == 'aws-iam-012'
    assert GITHUB in finding.issue and 'sub' in finding.issue and 'repository_owner_id' in finding.issue
    assert finding.risk == ('Anyone with an account on this shared provider (any repository, project or app) '
                            'can assume this role')
    irsa, = _iam012(_role('irsa', _oidc(EKS)))
    assert 'service account' in irsa.risk and EKS in irsa.issue and 'Anyone' not in irsa.risk
    cognito, = _iam012(_role('pool', _oidc('cognito-identity.amazonaws.com', arn=False)))
    assert cognito.issue.endswith('(no condition pins aud)') and 'identity pool of the account' in cognito.risk


def test_federated_list_and_one_finding_per_role():
    stmt = _oidc(GITHUB, GH_AUD)
    stmt['Principal']['Federated'] = [f"arn:aws:iam::{ACCOUNT_ID}:saml-provider/Okta", stmt['Principal']['Federated']]
    findings = _iam012(_role('both', stmt, _oidc('gitlab.com')))
    assert [(f.resource_id, f.severity.value) for f in findings] == [('both', 'critical')]
    assert GITHUB in findings[0].issue and 'gitlab' not in findings[0].issue


def test_federated_list_names_the_open_provider_not_the_first():
    """Review of lot 138: the finding names the provider that is open, not Federated[0]."""
    stmt = _oidc(GITHUB)
    stmt['Principal']['Federated'] = ['idp.example.com', f"arn:aws:iam::{ACCOUNT_ID}:oidc-provider/{EKS}",
                                      stmt['Principal']['Federated']]
    stmt['Condition'] = {"StringEquals": {f"{EKS}:sub": "system:serviceaccount:ns:app"}}
    finding, = _iam012(_role('r', stmt))
    assert finding.issue.startswith(f"Web identity role open to every identity of {GITHUB} ")
    assert finding.severity.value == 'critical'


def test_web_identity_pinned_statement_does_not_hide_the_aws_principal_branch():
    """A pinned OIDC statement next to a cross-account statement: the latter is still read."""
    cross = {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999999999999:root"}, "Action": "sts:AssumeRole"}
    pinned = _oidc(GITHUB, {"StringLike": {f"{GITHUB}:sub": "repo:my-org/*"}})
    findings = _iam012(_role('mixed', pinned, cross))
    assert [f.issue for f in findings] == ['Cross-account role without ExternalId']


def test_claim_pinned_rules():
    from kosty.providers.aws.services.iam.check_cross_account_no_external_id import _claim_pinned, _SUBJECT
    key = f'{GITHUB}:sub'
    assert _claim_pinned({"StringLike": {key: "repo:o/*"}}, key, _SUBJECT)
    assert not _claim_pinned({"StringLike": {key: "repo:o/*"}}, key, None)        # id claim: no wildcard
    assert _claim_pinned({"StringLike": {key: "repo:o/r"}}, key, None)           # no wildcard: one value
    assert _claim_pinned({"StringEquals": {key: "repo:*"}}, key, _SUBJECT)       # StringEquals is literal
    assert not _claim_pinned({"StringLike": {key: "repo:?/*"}}, key, _SUBJECT)
    assert not _claim_pinned({"StringLike": {key: []}}, key, _SUBJECT)
    assert not _claim_pinned({"StringLike": {key: ""}}, key, _SUBJECT)
    assert not _claim_pinned({"StringLike": "repo:o/*"}, key, _SUBJECT)
    assert not _claim_pinned("not-a-dict", key, _SUBJECT)
    assert not _claim_pinned({"StringLike": {f'{GITHUB}:aud': "repo:o/*"}}, key, _SUBJECT)
    assert not _claim_pinned({"Null": {key: "false"}}, key, _SUBJECT)
    assert not _claim_pinned({"ForAllValues:StringEquals": {key: "repo:o/r"}}, key, _SUBJECT)


# ==========================================================================
# 2. public exposure: EKS publicAccessCidrs covering the internet together
# ==========================================================================
def _eks(cidrs):
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    aws = StubbedAWS()
    eks = aws.stub('eks')
    eks.add_response('list_clusters', {'clusters': ['c1']})
    vpc = {'endpointPublicAccess': True, 'endpointPrivateAccess': True}
    if cidrs is not None:
        vpc['publicAccessCidrs'] = cidrs
    eks.add_response('describe_cluster', {'cluster': {
        'name': 'c1', 'version': '1.31', 'endpoint': 'https://x.eks.amazonaws.com', 'resourcesVpcConfig': vpc,
        'logging': {'clusterLogging': [{'types': ['audit'], 'enabled': True}]}}}, {'name': 'c1'})
    with aws:
        result, = PublicExposureService()._check_eks(aws.session, aws.region)
    return result


@pytest.mark.parametrize('cidrs', [
    ['0.0.0.0/1', '128.0.0.0/1'],                       # every IPv4 address, in two halves
    ['10.0.0.0/8', '0.0.0.0/1', '128.0.0.0/2', '192.0.0.0/2'],
    ['::/1', '8000::/1'],                               # every IPv6 address
    ['::/0'], ['0.0.0.0/0'], None,                      # absent: AWS's default is 0.0.0.0/0
])
def test_eks_public_cidrs_covering_the_internet_are_open(cidrs):
    """Bug: 0.0.0.0/1 + 128.0.0.0/1 was "Public CIDR restricted ✓" (literal comparison),
    though security groups (sg_utils) already read it as the internet."""
    result = _eks(cidrs)
    # critical since lot 176: the private endpoint and audit logging (✓ here) do not restrict
    # who reaches the public endpoint (high before)
    assert 'Public CIDR 0.0.0.0/0 ✗' in result['Protections'] and result['severity'] == 'critical'


@pytest.mark.parametrize('cidrs', [['203.0.113.0/24'], ['0.0.0.0/1'], ['0.0.0.0/1', '::/1'], [], ['not-a-cidr']])
def test_eks_restricted_public_cidrs(cidrs):
    assert 'Public CIDR restricted ✓' in _eks(cidrs)['Protections']


# ==========================================================================
# 3. EC2: public address on a secondary interface or a secondary private IP
# ==========================================================================
SSH_OPEN = {'GroupId': 'sg-ssh', 'GroupName': 'ssh', 'IpPermissions': [
    {'IpProtocol': 'tcp', 'FromPort': 22, 'ToPort': 22, 'IpRanges': [{'CidrIp': '0.0.0.0/0'}]}]}
WEB_ONLY = {'GroupId': 'sg-web', 'GroupName': 'web', 'IpPermissions': [
    {'IpProtocol': 'tcp', 'FromPort': 443, 'ToPort': 443, 'IpRanges': [{'CidrIp': '0.0.0.0/0'}]}]}


def _groups(*names):
    return [{'GroupId': n, 'GroupName': n} for n in names]


def _instance(eth0, eth1, instance_groups=('sg-ssh',), **extra):
    """eth0 / eth1: dicts merged into each interface (Association, PrivateIpAddresses, Groups)."""
    inst = {'InstanceId': 'i-0123456789abcdef0', 'InstanceType': 't3.micro', 'State': {'Name': 'running'},
            'PrivateIpAddress': '10.0.0.5', 'SecurityGroups': _groups(*instance_groups),
            'MetadataOptions': {'HttpTokens': 'required', 'HttpEndpoint': 'enabled'},
            'NetworkInterfaces': [
                dict({'NetworkInterfaceId': 'eni-0', 'Attachment': {'DeviceIndex': 0}, 'PrivateIpAddress': '10.0.0.5',
                      'Groups': _groups(*instance_groups)}, **eth0),
                dict({'NetworkInterfaceId': 'eni-1', 'Attachment': {'DeviceIndex': 1}, 'PrivateIpAddress': '10.0.1.5',
                      'Groups': _groups(*instance_groups)}, **eth1)]}
    inst.update(extra)
    return inst


EIP = {'Association': {'PublicIp': '203.0.113.10', 'IpOwnerId': ACCOUNT_ID}}
SECONDARY_IP_EIP = {'PrivateIpAddresses': [
    {'Primary': True, 'PrivateIpAddress': '10.0.1.5'},
    {'Primary': False, 'PrivateIpAddress': '10.0.1.6', 'Association': {'PublicIp': '203.0.113.11'}}]}


def _exposure(inst, *groups):
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    aws = StubbedAWS()
    ec2 = aws.stub('ec2')
    ec2.add_response('describe_instances', {'Reservations': [{'Instances': [inst]}]})
    if groups:
        ec2.add_response('describe_security_groups', {'SecurityGroups': list(groups)},
                         {'GroupIds': [g['GroupId'] for g in groups]})
    with aws:
        return _quietly(lambda: PublicExposureService()._check_ec2_public_ips(aws.session, aws.region))


@pytest.mark.parametrize('eth1, address', [(EIP, '203.0.113.10'), (SECONDARY_IP_EIP, '203.0.113.11')])
def test_public_exposure_sees_a_public_ip_on_a_secondary_interface(eth1, address):
    """Bug: PublicIpAddress is eth0's primary private IP's address only: an Elastic IP on
    eth1 or on a secondary private IP was not seen, the instance was not listed."""
    result, = _exposure(_instance({}, eth1), SSH_OPEN)
    assert result['ResourceId'] == 'i-0123456789abcdef0' and result['Details']['PublicIP'] == address
    assert 'SG open ports: 22 ✗' in result['Protections']


def test_public_exposure_reads_the_groups_of_the_public_interface():
    """eth0 (private only) has the SSH group, eth1 (Elastic IP) only HTTPS: web-only."""
    inst = _instance({'Groups': _groups('sg-ssh')}, dict(EIP, Groups=_groups('sg-web')),
                     instance_groups=('sg-ssh', 'sg-web'))
    result, = _exposure(inst, WEB_ONLY)
    assert 'SG web-only ✓' in result['Protections'], result['Protections']
    # and the other way round: the public interface's own SSH group is what counts
    inst = _instance({'Groups': _groups('sg-web')}, dict(EIP, Groups=_groups('sg-ssh')),
                     instance_groups=('sg-web', 'sg-ssh'))
    result, = _exposure(inst, SSH_OPEN)
    assert 'SG open ports: 22 ✗' in result['Protections']


def test_public_exposure_unreadable_group_named_once():
    inst = _instance(dict(EIP, Groups=_groups('sg-gone')), dict(SECONDARY_IP_EIP, Groups=_groups('sg-gone')),
                     PublicIpAddress='203.0.113.10')
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    aws = StubbedAWS()
    ec2 = aws.stub('ec2')
    ec2.add_response('describe_instances', {'Reservations': [{'Instances': [inst]}]})
    ec2.add_client_error('describe_security_groups', service_error_code='InvalidGroup.NotFound',
                         expected_params={'GroupIds': ['sg-gone']})
    ec2.add_client_error('describe_security_groups', service_error_code='InvalidGroup.NotFound',
                         expected_params={'GroupIds': ['sg-gone']})
    with aws:
        result, = _quietly(lambda: PublicExposureService()._check_ec2_public_ips(aws.session, aws.region))
    assert 'SG sg-gone unknown' in result['Protections']


def test_public_exposure_private_instance_stays_out():
    assert _exposure(_instance({}, {})) == []


def _ec2_008(inst, *groups):
    from kosty.providers.aws.services.ec2.check_public_non_web import check_public_non_web
    aws = StubbedAWS()
    ec2 = aws.stub('ec2')
    ec2.add_response('describe_instances', {'Reservations': [{'Instances': [inst]}]})
    if groups:
        ec2.add_response('describe_security_groups', {'SecurityGroups': list(groups)},
                         {'GroupIds': [g['GroupId'] for g in groups]})
    with aws:
        return _quietly(lambda: check_public_non_web(session=aws.session, region=aws.region))


@pytest.mark.parametrize('eth1, address', [(EIP, '203.0.113.10'), (SECONDARY_IP_EIP, '203.0.113.11')])
def test_ec2_008_sees_a_public_ip_on_a_secondary_interface(eth1, address):
    """Bug: ec2-008 read PublicIpAddress only."""
    finding, = _ec2_008(_instance({}, eth1), SSH_OPEN)
    assert finding.issue == f'Public IP ({address}) on non-web instance'


def test_ec2_008_reads_the_groups_of_the_public_interface():
    # eth1 public with an HTTPS group: a web instance, whatever eth0's group
    inst = _instance({'Groups': _groups('sg-ssh')}, dict(EIP, Groups=_groups('sg-web')),
                     instance_groups=('sg-ssh', 'sg-web'))
    assert _ec2_008(inst, WEB_ONLY) == []
    # eth0 (private) has the web group, eth1 (public) SSH only: not a web exposure
    inst = _instance({'Groups': _groups('sg-web')}, dict(EIP, Groups=_groups('sg-ssh')),
                     instance_groups=('sg-web', 'sg-ssh'))
    assert [f.resource_id for f in _ec2_008(inst, SSH_OPEN)] == ['i-0123456789abcdef0']
    # an IPv6-only interface is no public IPv4 for ec2-008
    inst = _instance({'Groups': _groups('sg-web')}, {'Ipv6Addresses': [{'Ipv6Address': '2600:1f18::1'}]})
    assert _ec2_008(inst) == []


def _ssh_check(inst, *groups):
    from kosty.providers.aws.services.ec2.check_open_ports import check_ssh_open
    aws = StubbedAWS()
    ec2 = aws.stub('ec2')
    ec2.add_response('describe_security_groups', {'SecurityGroups': list(groups)})
    ec2.add_response('describe_instances', {'Reservations': [{'Instances': [inst]}]})
    with aws:
        return _quietly(lambda: check_ssh_open(session=aws.session, region=aws.region))


def test_ec2_005_reads_the_public_interface_and_its_groups():
    # Elastic IP on a secondary private IP of eth1, whose group opens SSH
    inst = _instance({'Groups': _groups('sg-web')}, dict(SECONDARY_IP_EIP, Groups=_groups('sg-ssh')),
                     instance_groups=('sg-web', 'sg-ssh'))
    assert [f.issue for f in _ssh_check(inst, SSH_OPEN, WEB_ONLY)] == ['SSH port 22 open to 0.0.0.0/0']
    # the SSH group is on the private eth0 only: not reachable
    inst = _instance({'Groups': _groups('sg-ssh')}, dict(EIP, Groups=_groups('sg-web')),
                     instance_groups=('sg-ssh', 'sg-web'))
    assert _ssh_check(inst, SSH_OPEN, WEB_ONLY) == []


def _eip_003(addr, inst, *groups):
    from kosty.providers.aws.services.eip.check_eips_advanced import check_eips_with_dangerous_sg
    aws = StubbedAWS()
    ec2 = aws.stub('ec2')
    ec2.add_response('describe_addresses', {'Addresses': [addr]})
    ec2.add_response('describe_instances', {'Reservations': [{'Instances': [inst]}]},
                     {'InstanceIds': [inst['InstanceId']]})
    if groups:
        ec2.add_response('describe_security_groups', {'SecurityGroups': list(groups)},
                         {'GroupIds': [g['GroupId'] for g in groups]})
    with aws:
        return _quietly(lambda: check_eips_with_dangerous_sg(session=aws.session, region=aws.region))


def test_eip_003_reads_the_groups_of_the_interface_the_address_is_on():
    addr = {'PublicIp': '203.0.113.10', 'AllocationId': 'eipalloc-1', 'InstanceId': 'i-0123456789abcdef0',
            'NetworkInterfaceId': 'eni-1', 'Domain': 'vpc'}
    inst = _instance({'Groups': _groups('sg-ssh')}, dict(EIP, Groups=_groups('sg-web')),
                     instance_groups=('sg-ssh', 'sg-web'))
    assert _eip_003(addr, inst, WEB_ONLY) == []
    inst = _instance({'Groups': _groups('sg-web')}, dict(EIP, Groups=_groups('sg-ssh')),
                     instance_groups=('sg-web', 'sg-ssh'))
    assert [f.resource_id for f in _eip_003(addr, inst, SSH_OPEN)] == ['203.0.113.10']
    # an interface listed without its groups, or not listed: the instance's groups
    inst = _instance({}, {k: v for k, v in EIP.items()}, instance_groups=('sg-ssh',))
    del inst['NetworkInterfaces'][1]['Groups']
    assert [f.resource_id for f in _eip_003(addr, inst, SSH_OPEN)] == ['203.0.113.10']
    assert [f.resource_id for f in _eip_003(dict(addr, NetworkInterfaceId='eni-9'), inst, SSH_OPEN)] == ['203.0.113.10']


# --- sg_utils helpers --------------------------------------------------------------------------
def test_public_interfaces_and_families():
    from kosty.providers.aws.sg_utils import public_families, public_interfaces, public_ipv4
    inst = _instance({}, dict(SECONDARY_IP_EIP, Groups=_groups('sg-b')), instance_groups=('sg-a',))
    assert public_interfaces(inst) == [(['sg-b'], {'0.0.0.0/0'})]
    assert public_ipv4(inst) == '203.0.113.11' and public_families(inst) == {'0.0.0.0/0'}
    # PublicIpAddress mirrored on eth0's Association: read once, with eth0's groups
    inst = _instance(dict(EIP, Groups=_groups('sg-0')), {'Ipv6Addresses': [{'Ipv6Address': '2600::1'}],
                                                        'Groups': _groups('sg-1')},
                     PublicIpAddress='203.0.113.10', Ipv6Address='2600::1')
    assert public_interfaces(inst) == [(['sg-0'], {'0.0.0.0/0'}), (['sg-1'], {'::/0'})]
    # instance-level addresses no interface entry carries: the instance's groups
    inst = {'PublicIpAddress': '198.51.100.7', 'Ipv6Address': '2600::2', 'SecurityGroups': _groups('sg-i'),
            'NetworkInterfaces': [{'Ipv6Addresses': []}]}
    assert public_interfaces(inst) == [(['sg-i'], {'0.0.0.0/0', '::/0'})]
    assert public_ipv4(inst) == '198.51.100.7'
    assert public_interfaces({}) == [] and public_ipv4({}) == '' and public_families({}) == set()
    # the same Elastic IP listed on the interface and its primary private IP is one address
    eni = dict(EIP, PrivateIpAddresses=[dict(EIP, Primary=True)])
    from kosty.providers.aws.sg_utils import _interface_ipv4s
    assert _interface_ipv4s(eni) == ['203.0.113.10']


# Every claim of the IAM User Guide's tables (verified against the guide, not read from
# the module): (provider, claims that say whose token it is, shared issuer?).
CLAIMS = [
    ('accounts.google.com', ['aud', 'oaud', 'sub', 'google/organization_number'], True),
    ('graph.facebook.com', ['app_id', 'id'], True),
    ('www.amazon.com', ['app_id', 'user_id', 'sub'], True),
    (GITHUB, ['sub', 'job_workflow_ref', 'repository', 'repository_id', 'repository_owner_id', 'enterprise_id'],
     True),
    ('vstoken.actions.githubusercontent.com', ['sub'], True),
    ('oidc-configuration.audit-log.githubusercontent.com', ['sub'], True),
    ('gitlab.com', ['sub', 'namespace_id', 'project_id'], True),
    ('app.terraform.io', ['sub'], True),
    ('agent.buildkite.com', ['sub'], True),
    ('oidc.codefresh.io', ['sub'], True),
    ('studio.datachain.ai/api', ['sub'], True),
    ('scalr.io', ['sub'], True),
    ('tokens.cloud.shisho.dev', ['sub'], True),
    ('proidc.upbound.io', ['sub'], True),
    ('api.pulumi.com/oidc', ['aud', 'sub'], True),
    ('sandboxes.cloud', ['aud'], True),
    ('oidc.vercel.com', ['aud', 'sub'], True),
    (TURBONOMIC, ['sub'], True),
    ('rh-oidc.s3.us-east-1.amazonaws.com/22ejnvnnturfmt6km08idd0nt4hekbn7', ['sub'], True),
    ('rh-oidc.s3.us-east-1.amazonaws.com/23e3sd27sju1hoou6ohfs68vbno607tr', ['sub'], True),
    ('rh-oidc.s3.us-east-1.amazonaws.com/23ne21h005qjl3n33d8dui5dlrmv2tmg', ['sub'], True),
    ('oidc.op1.openshiftapps.com/2f785sojlpb85i7402pk3qogugim5nfb', ['sub'], True),
    ('oidc.op1.openshiftapps.com/2c51blsaqa9gkjt0o9rt11mle8mmropu', ['sub'], True),
    (GH_ENTERPRISE, ['sub', 'job_workflow_ref', 'repository', 'repository_id', 'repository_owner_id'], False),
    ('cognito-identity.amazonaws.com', ['aud'], False),
    (EKS, ['sub'], False),
    (CIRCLECI, ['sub', 'oidc.circleci.com/project-id'], False),
]


@pytest.mark.parametrize('provider, claims, shared', CLAIMS, ids=[c[0] for c in CLAIMS])
def test_each_provider_and_claim(provider, claims, shared):
    finding, = _iam012(_role('r', _oidc(provider, {"StringEquals": {f"{provider}:amr": "authenticated"}})))
    assert finding.severity.value == ('critical' if shared else 'high')
    assert finding.issue == (f"Web identity role open to every identity of {provider} "
                             f"(no condition pins {' / '.join(claims)})")
    for claim in claims:
        assert _rated(_oidc(provider, {"StringEquals": {f"{provider}:{claim}": "repo:one-owner/exact-value"}})) is None, claim


def test_sentinel_names_the_session_name_key():
    finding, = _iam012(_role('r', _oidc(SENTINEL)))
    assert finding.issue == (f"Web identity role open to every identity of {SENTINEL} "
                             "(no condition pins sts:RoleSessionName)")
    assert finding.severity.value == 'critical'


def test_odd_federated_values_do_not_stop_the_role():
    """A null / unknown Federated statement, then Principal "*": the role is still read."""
    anyone = {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}
    for odd in ({"Federated": None}, {"Federated": ""}, {"Federated": "idp.example.com"},
                {"Federated": f"arn:aws:iam::{ACCOUNT_ID}:saml-provider/Okta"}):
        stmt = {"Effect": "Allow", "Principal": odd, "Action": "sts:AssumeRoleWithWebIdentity"}
        assert [f.severity.value for f in _iam012(_role('r', stmt, anyone))] == ['critical'], odd


def test_head_must_start_the_value():
    from kosty.providers.aws.services.iam.check_cross_account_no_external_id import _claim_pinned, _SUBJECT
    key = f'{GITHUB}:sub'
    assert not _claim_pinned({"StringLike": {key: "ab/cd:ef:*"}}, key, _SUBJECT)


def test_iam_012_description_names_web_identity():
    from kosty.core.loader import PluginLoader
    from kosty.core.registry import registry
    from tests.conftest import _services_dir
    PluginLoader().load_directory(_services_dir())
    description = registry.get_check('aws-iam-012')['metadata'].description
    assert description == 'Find cross-account roles without ExternalId and web identity roles any token can assume'
    from kosty.cli.iam_commands import iam_check_cross_account_no_external_id
    assert iam_check_cross_account_no_external_id.help == description
    import os
    with open(os.path.join(os.path.dirname(__file__), '..', 'docs', 'SERVICES.md'), encoding='utf-8') as fh:
        assert f'| global | {description} |' in fh.read()


# --------------------------------------------------------------------------
# Review of lot 138: mutants of the interface reading
# --------------------------------------------------------------------------
SSH_V6_ONLY = {'GroupId': 'sg-ssh6', 'GroupName': 'ssh6', 'IpPermissions': [
    {'IpProtocol': 'tcp', 'FromPort': 22, 'ToPort': 22, 'Ipv6Ranges': [{'CidrIpv6': '::/0'}]}]}
SSH_DUAL = {'GroupId': 'sg-ssh2', 'GroupName': 'ssh2', 'IpPermissions': [
    {'IpProtocol': 'tcp', 'FromPort': 22, 'ToPort': 22, 'IpRanges': [{'CidrIp': '0.0.0.0/0'}],
     'Ipv6Ranges': [{'CidrIpv6': '::/0'}]}]}
V6 = {'Ipv6Addresses': [{'Ipv6Address': '2600:1f18::1'}]}


def test_interface_listed_with_no_groups_is_not_read_with_the_instance_groups():
    from kosty.providers.aws.sg_utils import public_interfaces
    inst = {'SecurityGroups': _groups('sg-ssh'),
            'NetworkInterfaces': [{'Association': {'PublicIp': '203.0.113.10'}, 'Groups': []}]}
    assert public_interfaces(inst) == [([], {'0.0.0.0/0'})]
    del inst['NetworkInterfaces'][0]['Groups']        # listed without its groups: the instance's
    assert public_interfaces(inst) == [(['sg-ssh'], {'0.0.0.0/0'})]


def test_ec2_005_rule_for_a_family_the_public_interface_lacks():
    """::/0 on an interface with a public IPv4 only exposes nothing."""
    inst = _instance({}, dict(EIP, Groups=_groups('sg-ssh6')), instance_groups=('sg-ssh6',))
    assert _ssh_check(inst, SSH_V6_ONLY) == []
    finding, = _ssh_check(_instance({}, dict(EIP, **V6, Groups=_groups('sg-ssh2')), instance_groups=('sg-ssh2',)),
                          SSH_DUAL)
    assert finding.issue == 'SSH port 22 open to 0.0.0.0/0 and ::/0'


def test_ec2_008_reads_only_the_groups_of_public_ipv4_interfaces():
    # eth0 IPv6-only with the web group, eth1 Elastic IP with SSH only: non-web on IPv4
    inst = _instance(dict(V6, Groups=_groups('sg-web')), dict(EIP, Groups=_groups('sg-ssh')),
                     instance_groups=('sg-web', 'sg-ssh'))
    assert [f.resource_id for f in _ec2_008(inst, SSH_OPEN)] == ['i-0123456789abcdef0']


def test_public_exposure_reads_the_families_and_every_group_of_the_interface():
    inst = _instance({}, dict(EIP, Groups=_groups('sg-ssh6')), instance_groups=('sg-ssh6',))
    result, = _exposure(inst, SSH_V6_ONLY)
    # nothing open on the interface's IPv4: restricted (lot 176; no SG entry before)
    assert [p for p in result['Protections'] if p.startswith('SG ')] == ['SG restricted ✓'], result['Protections']
    inst = _instance({}, dict(EIP, Groups=_groups('sg-web', 'sg-ssh')), instance_groups=('sg-web', 'sg-ssh'))
    result, = _exposure(inst, SSH_OPEN, WEB_ONLY)   # described sorted
    assert [p for p in result['Protections'] if p.startswith('SG ')] == ['SG open ports: 22, 443 ✗']
