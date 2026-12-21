"""Offline tests for the --deep handling of aws-iam-018 and the Bedrock log checks.

aws-iam-018 runs pattern matching on every scan and only adds the
SimulatePrincipalPolicy confirmation when deep=True. `kosty audit --deep`
forwards the flag down to ScanEngine.run.

No boto3/STS/network: the session is a MagicMock whose .client() returns
MagicMock IAM/STS clients with canned responses.
"""

import asyncio
import importlib
from unittest.mock import AsyncMock, MagicMock, patch

from botocore.exceptions import ClientError
from click.testing import CliRunner

from kosty.core.engine import ScanEngine
from kosty.core.models import ScanResult
from kosty.providers.aws import session_utils
from tests.aws_stubs import strict_clients

ACCOUNT_ID = "123456789012"
USER_ARN = f"arn:aws:iam::{ACCOUNT_ID}:user/alice"
IAM_MODULE = "kosty.providers.aws.services.iam.check_privilege_escalation"


def _iam_client(eval_decision="allowed"):
    """IAM mock: one user whose inline policy allows iam:CreatePolicyVersion on *."""
    iam = MagicMock()
    pages = {
        "list_users": [{"Users": [{"UserName": "alice", "Arn": USER_ARN}]}],
        "list_roles": [{"Roles": []}],
    }

    def _paginator(name):
        paginator = MagicMock()
        if name == "get_account_authorization_details":
            # the snapshot is refused: the per-resource path, on purpose (it
            # was a KeyError from this dict)
            paginator.paginate.side_effect = ClientError(
                {"Error": {"Code": "AccessDenied", "Message": "x"}}, "GetAccountAuthorizationDetails")
            return paginator
        paginator.paginate.return_value = pages[name]
        return paginator

    iam.get_paginator.side_effect = _paginator
    iam.list_user_policies.return_value = {"PolicyNames": ["escalate"]}
    iam.get_user_policy.return_value = {"PolicyDocument": {
        "Statement": [{"Effect": "Allow", "Action": "iam:CreatePolicyVersion", "Resource": "*"}],
    }}
    iam.list_attached_user_policies.return_value = {"AttachedPolicies": []}
    iam.get_user.return_value = {"User": {"UserName": "alice", "Arn": USER_ARN}}   # no boundary (lot 179)
    iam.simulate_principal_policy.return_value = {
        "EvaluationResults": [{"EvalDecision": eval_decision}],
    }
    return iam


def _session(iam):
    """MagicMock session dispatching 'iam' and 'sts' to canned clients."""
    sts = MagicMock()
    sts.get_caller_identity.return_value = {"Account": ACCOUNT_ID}
    clients = {"iam": iam, "sts": sts}
    session = MagicMock()
    session.client.side_effect = strict_clients(clients)
    return session


def _load_iam_check():
    """Import the real aws-iam-018 module so it registers on the clean registry."""
    session_utils._cache.clear()
    importlib.import_module(IAM_MODULE)


def test_privilege_escalation_runs_without_deep(clean_registry):
    """With deep=False the engine runs aws-iam-018 and returns pattern findings."""
    _load_iam_check()
    iam = _iam_client()

    result = ScanEngine(max_workers=1).run(_session(iam), ["us-east-1"], deep=False)

    ids = [f.check_id for f in result.findings]
    assert ids == ["aws-iam-018"]
    assert "CreatePolicyVersion" in result.findings[0].issue
    assert "[CONFIRMED]" not in result.findings[0].issue
    iam.simulate_principal_policy.assert_not_called()


def test_privilege_escalation_deep_drops_rejected_path(clean_registry):
    """With deep=True _simulate runs, and a path it explicitly denies is dropped."""
    _load_iam_check()
    iam = _iam_client(eval_decision="explicitDeny")

    result = ScanEngine(max_workers=1).run(_session(iam), ["us-east-1"], deep=True)

    iam.simulate_principal_policy.assert_called()
    assert result.findings == []


def test_privilege_escalation_deep_confirms_allowed_path(clean_registry):
    """With deep=True an allowed simulation keeps the finding and marks it confirmed."""
    _load_iam_check()
    iam = _iam_client(eval_decision="allowed")

    result = ScanEngine(max_workers=1).run(_session(iam), ["us-east-1"], deep=True)

    assert len(result.findings) == 1
    assert result.findings[0].issue.endswith("[CONFIRMED]")


def test_bedrock_log_checks_stay_deep_only(clean_registry):
    """bedrock-011/012 stay opt-in and no longer build an unreachable --deep hint."""
    from kosty.core.registry import registry
    sizing = importlib.import_module(
        "kosty.providers.aws.services.bedrock.check_premium_model_sizing")
    batch = importlib.import_module(
        "kosty.providers.aws.services.bedrock.check_batch_eligible")

    assert registry.get_check("aws-bedrock-011")["metadata"].requires_deep is True
    assert registry.get_check("aws-bedrock-012")["metadata"].requires_deep is True

    session_utils._cache.clear()
    session = _session(MagicMock())
    assert sizing.check_premium_model_for_simple_tasks(session=session, region="us-east-1") == []
    assert batch.check_on_demand_batch_eligible(session=session, region="us-east-1") == []


def test_audit_command_forwards_deep(tmp_path):
    """`kosty audit --deep` builds the EngineScanner with deep=True."""
    from kosty.cli import cli

    config = tmp_path / "kosty.yaml"
    config.write_text("default: {}\n")
    reporter = MagicMock()
    reporter.generate_summary_report.return_value = "summary"
    scanner = MagicMock()
    scanner.run_comprehensive_scan = AsyncMock(return_value=reporter)

    with patch("kosty.core.engine_scanner.EngineScanner", return_value=scanner) as scanner_cls, \
            patch("kosty.core.config.ConfigManager.get_aws_session", return_value=MagicMock()):
        outcome = CliRunner().invoke(cli, ["--config-file", str(config), "audit", "--deep"])

    assert outcome.exit_code == 0, outcome.output
    assert scanner_cls.call_args.kwargs["deep"] is True


def test_engine_scanner_passes_deep_to_engine():
    """EngineScanner(deep=True) forwards deep=True to ScanEngine.run."""
    from kosty.core.engine_scanner import EngineScanner

    with patch.object(EngineScanner, "_load_plugins"):
        scanner = EngineScanner(False, ["us-east-1"], 1, session=MagicMock(), deep=True)
    scanner._engine = MagicMock()
    scanner._engine.run.return_value = ScanResult()

    asyncio.run(scanner._run_single_account_scan([]))

    assert scanner._engine.run.call_args.kwargs["deep"] is True


def test_iam_audit_commands_accept_deep():
    """`kosty iam audit --deep` and `security-audit --deep` forward deep=True."""
    from kosty.cli import cli

    for command in ("audit", "security-audit"):
        with patch("kosty.cli.iam_commands.execute_engine_command") as execute:
            outcome = CliRunner().invoke(cli, ["iam", command, "--deep"])
        assert outcome.exit_code == 0, outcome.output
        assert execute.call_args.kwargs["deep"] is True


def test_privilege_escalation_deep_keeps_an_implicitly_denied_path(clean_registry):
    """Audit 32: the simulation runs on resource "*", which an Allow scoped to
    role/* or user/${aws:username} does not match as written: an implicit deny
    there does not close the path, which is kept (not confirmed)."""
    _load_iam_check()
    iam = _iam_client(eval_decision="implicitDeny")
    result = ScanEngine(max_workers=1).run(_session(iam), ["us-east-1"], deep=True)
    iam.simulate_principal_policy.assert_called()
    assert [f.resource_id for f in result.findings] == ["alice"]
