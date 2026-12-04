from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
import fnmatch
from kosty.providers.aws.services.iam import _authz as authz
from kosty.providers.aws.services.iam._permissions import (_get_actions, is_service_linked_role,
                                                           permissions_from_snapshot)
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3

# Actions that mean "can run GenAI / ML workloads".
_AI_PROBES = ('bedrock:invokemodel', 'bedrock:invokemodelwithresponsestream',
              # Bedrock Agents / Knowledge Bases run models on the caller's behalf
              'bedrock:invokeagent', 'bedrock:invokeinlineagent', 'bedrock:retrieveandgenerate',
              # flows, batch inference and bidirectional streams run models too
              'bedrock:invokeflow', 'bedrock:createmodelinvocationjob',
              'bedrock-agentcore:invokeagentruntime', 'bedrock-agentcore:invokeagentruntimeforuser',
              'sagemaker:invokeendpoint', 'sagemaker:invokeendpointasync',
              'sagemaker:invokeendpointwithresponsestream', 'sagemaker:createendpoint')


@register_check(check_id="aws-bedrock-004", service="Bedrock", provider="aws", finding_type=FindingType.SECURITY, description="Find IAM roles with AI permissions not tagged as approved", region_scope="global")
def check_shadow_ai(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag unapproved AI usage across the organization."""
    iam = session.client('iam')
    account_id = get_account_id(session)
    findings = []

    def flag(role):
        findings.append(Finding(
            check_id="aws-bedrock-004", service="Bedrock",
            resource_id=role['RoleName'], region=region, account_id=account_id,
            issue="IAM role with AI/ML permissions not tagged as approved project",
            severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
            risk="Potential shadow AI — untracked GenAI spend and data exposure",
            arn=role['Arn'],
        ))

    snap = authz.snapshot(session, iam)
    if snap is not None:
        for role in snap.roles:
            try:  # one unexpected role must not abort the whole account
                if is_service_linked_role(role):
                    continue
                # Inline, customer-managed and AWS-managed documents, by content:
                # a policy named "DenyBedrockAll" or "BedrockReadOnly" is not AI use.
                has_ai = _ai_grant(permissions_from_snapshot(snap, 'Role', role, iam))
                if has_ai and not _approved(role.get('Tags', []) or []):
                    flag(role)
            except Exception as _exc:
                handle_check_error(_exc)
        return findings
    try:
        paginator = iam.get_paginator('list_roles')
        for page in paginator.paginate():
            for role in page['Roles']:
                if is_service_linked_role(role):
                    continue
                try:
                    has_ai = _ai_grant(_get_actions(iam, 'Role', role['RoleName'], role.get('Arn')))
                except Exception as _exc:
                    handle_check_error(_exc)
                    continue
                if not has_ai:
                    continue
                try:
                    tags = {t['Key']: t['Value'] for t in iam.list_role_tags(RoleName=role['RoleName']).get('Tags', [])}
                except Exception as _exc:
                    # e.g. the role was deleted mid-scan: skip it, keep scanning.
                    handle_check_error(_exc)
                    continue
                if not any(k.lower() in ['ai-project', 'ai_project', 'ml-project', 'ml_project', 'genai'] for k in tags):
                    findings.append(Finding(
                        check_id="aws-bedrock-004", service="Bedrock",
                        resource_id=role['RoleName'], region=region, account_id=account_id,
                        issue="IAM role with AI/ML permissions not tagged as approved project",
                        severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                        risk="Potential shadow AI — untracked GenAI spend and data exposure",
                        arn=role['Arn'],
                    ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def _ai_grant(perms) -> bool:
    """True when a policy explicitly grants Bedrock / SageMaker invocation.

    Only patterns naming the service count ('bedrock:*', 'bedrock:Invoke*',
    'sagemaker:InvokeEndpoint'): an administrator role ('*', NotAction) can do
    anything, which is not "shadow AI".
    """
    # Any resource: a least-privilege role (InvokeModel on one model) uses AI too.
    return any(perms.names(probe)
               and any(str(p).split(':', 1)[0] in ('bedrock', 'bedrock-agentcore', 'sagemaker') and fnmatch.fnmatchcase(probe, str(p).replace('[', '[[]'))
                       for p in perms.named)
               for probe in _AI_PROBES)


def _approved(tags) -> bool:
    return any(str(t.get('Key', '')).lower() in ('ai-project', 'ai_project', 'ml-project', 'ml_project', 'genai')
               for t in tags)
