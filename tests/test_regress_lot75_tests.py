"""Regression tests for lot 75 (3.13.1, 18th audit): isolation really effective, mutation gaps."""

import os
import subprocess
import sys
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError
from click.testing import CliRunner

from kosty.core.models import ScanResult

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# --------------------------------------------------------------------------
# 1. botocore's models / SSO cache paths point at the empty HOME
# --------------------------------------------------------------------------

def test_botocore_paths_resolved_at_import_are_isolated():
    """Bug: HOME was isolated but botocore had resolved ~/.aws/models and the SSO
    cache at import (test collection): a model there failed 1012 tests."""
    import botocore.credentials
    import botocore.loaders
    import botocore.tokens
    home = os.environ["HOME"]
    for path in (botocore.loaders.Loader.CUSTOMER_DATA_PATH, botocore.credentials.SSOProvider._SSO_TOKEN_CACHE_DIR,
                 botocore.tokens.SSOTokenProvider._SSO_TOKEN_CACHE_DIR):
        assert path.startswith(home), path


def test_session_wide_isolation_covers_module_fixtures():
    """Making the session isolation non-autouse left the perf budget's module
    fixture with the developer's environment (150 x ProfileNotFound)."""
    out = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests/test_perf_budget.py"],
                         capture_output=True, text=True, timeout=300, cwd=ROOT,
                         env=dict(os.environ, AWS_PROFILE="nonexistent-profile-for-the-test"))
    assert out.returncode == 0, out.stdout[-2000:]


# --------------------------------------------------------------------------
# 2. save_to_notice in audit, --profiles and ai
# --------------------------------------------------------------------------

def _invoke(tmp_path, monkeypatch, args):
    from kosty.cli import cli
    from kosty.core.multi_profile_runner import MultiProfileRunner
    from kosty.providers.aws import session_utils
    monkeypatch.chdir(tmp_path)
    (tmp_path / "kosty.yaml").write_text("default:\n  regions: [us-east-1]\n")
    session = MagicMock()
    session.get_credentials.return_value = object()
    scanner = MagicMock()

    async def scan():
        reporter = MagicMock()
        reporter.results = {}
        return reporter
    scanner.run_comprehensive_scan.side_effect = scan
    scanner.errors, scanner.loader_errors = [], []
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=session), \
            patch.object(session_utils, "rejected_credentials", return_value=""), \
            patch("kosty.core.engine_scanner.EngineScanner", return_value=scanner), \
            patch.object(MultiProfileRunner, "run_parallel", lambda self, *a, **k: {}), \
            patch("kosty.cli.utils._run_scan", return_value=ScanResult()):
        return CliRunner().invoke(cli, ["--config-file", "kosty.yaml"] + args)


@pytest.mark.parametrize("args", [["audit"], ["audit", "--profiles"], ["ai", "audit"]])
def test_save_to_notice_everywhere(tmp_path, monkeypatch, args):
    result = _invoke(tmp_path, monkeypatch, args + ["--output", "console", "--save-to", "reports/"])
    assert "is ignored: the output is console" in result.output, result.output[-800:]


# --------------------------------------------------------------------------
# 3. Organization access validation failure on stderr
# --------------------------------------------------------------------------

def test_organization_validation_failure_goes_to_stderr(capsys):
    import asyncio
    from kosty.core.engine_scanner import EngineScanner
    scanner = EngineScanner(True, ["us-east-1"], 2, session=MagicMock(), load_plugins=False)
    error = ClientError({"Error": {"Code": "AWSOrganizationsNotInUseException", "Message": "no"}}, "ListAccounts")
    with patch.object(EngineScanner, "_org_session", side_effect=error):
        assert asyncio.run(scanner._validate_organization_access()) is False
    captured = capsys.readouterr()
    assert "Organization access validation failed" in captured.err
    assert "Organization access validation failed" not in captured.out


# --------------------------------------------------------------------------
# 4. IAM fallback: a denied inline policy does not hide the next one
# --------------------------------------------------------------------------

def test_fallback_reads_the_next_inline_policy_after_a_denied_one():
    from kosty.providers.aws.services.iam import _permissions
    iam = MagicMock()

    def get_user_policy(UserName, PolicyName):
        if PolicyName == "denied":
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "GetUserPolicy")
        return {"PolicyDocument": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}
    iam.get_user_policy.side_effect = get_user_policy
    pages = {"list_user_policies": ["denied", "admin"], "list_attached_user_policies": [], "list_groups_for_user": []}
    from kosty.providers.aws.error_utils import collect_contained_errors
    with patch.object(_permissions, "iter_items", side_effect=lambda c, op, key, **kw: iter(pages[op])):
        with collect_contained_errors("t", "us-east-1"):
            perms = _permissions._get_actions(iam, "User", "bob", "arn:aws:iam::123456789012:user/bob")
    assert _permissions.grants_everything(perms)


# --------------------------------------------------------------------------
# 5. Platform note only with a saving (ec2-002 / ec2-003)
# --------------------------------------------------------------------------

@pytest.mark.parametrize("check", ["idle", "oversized"])
def test_platform_note_only_with_a_saving(check):
    from tests.test_regress_lot39_cost import _ec2
    [(_severity, saving, risk)] = _ec2(check, "m5.xlarge", PlatformDetails="Windows",
                                       InstanceLifecycle="spot")
    assert saving == 0 and "Linux price" not in risk
