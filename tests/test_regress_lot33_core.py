"""Regression tests for lot 33 (3.12.1): core findings of the 6th audit.

- role_arn with a missing aws_profile exits 3 (it crashed with a traceback, exit 1);
- `kosty ai audit --organization` writes no report when the organization scan never started;
- Organizations unreachable or throttled exits 5, as documented (it exited 1);
- under --profiles an organization AccessDenied keeps its code (4), not 1;
- the dashboard shows the report's `errors` (an incomplete scan looked clean);
- Dependabot does not propose Python base-image upgrades the distroless runtime cannot run.
"""

import asyncio
import json
import os
import shutil
import subprocess
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import yaml
from botocore.exceptions import ClientError, EndpointConnectionError
from click.testing import CliRunner

from kosty.core.models import ScanResult
from tests.aws_stubs import ACCOUNT_ID

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class _FakeSession:
    region_name = "us-east-1"

    def get_credentials(self):
        return object()


# --------------------------------------------------------------------------
# 1. role_arn + a missing aws_profile
# --------------------------------------------------------------------------

CONFIG_ROLE_AND_MISSING_PROFILE = ("default:\n  role_arn: arn:aws:iam::123456789012:role/Audit\n"
                                   "  aws_profile: does-not-exist\n  regions: [us-east-1]\n")


@pytest.mark.parametrize("args", [["ec2", "audit"], ["audit", "--profiles"]])
def test_role_arn_with_a_missing_aws_profile_exits_3(tmp_path, monkeypatch, args):
    """Bug: the base session was built before the try block, so ProfileNotFound
    escaped as a traceback (exit 1); --profiles reported a failed profile (exit 1)."""
    from kosty.cli import cli
    monkeypatch.chdir(tmp_path)
    config = CONFIG_ROLE_AND_MISSING_PROFILE
    if "--profiles" in args:
        config = "profiles:\n  p:\n    role_arn: arn:aws:iam::123456789012:role/Audit\n" \
                 "    aws_profile: does-not-exist\n    regions: [us-east-1]\n"
    (tmp_path / "kosty.yaml").write_text(config)
    result = CliRunner().invoke(cli, ["--config-file", "kosty.yaml"] + args)
    assert result.exit_code == 3, result.output
    assert "Traceback" not in result.output


# --------------------------------------------------------------------------
# 2. ai audit --organization: no report after an organization abort
# --------------------------------------------------------------------------

def test_ai_audit_organization_abort_writes_no_report(tmp_path, monkeypatch):
    """Bug: 3.12.0 added the abort guard to the per-service commands, not to
    `kosty ai audit`: it wrote kosty_ai_unknown_*.json ({"unknown": []})."""
    from kosty.cli import cli
    from kosty.providers.aws import session_utils
    monkeypatch.chdir(tmp_path)
    (tmp_path / "kosty.yaml").write_text("default:\n  regions: [us-east-1]\n")
    scans = []

    def aborted(*a, **k):
        scans.append(k.get("service"))
        return ScanResult(errors=["organization: access validation failed: ClientError: An error occurred "
                                  "(AWSOrganizationsNotInUseException) when calling the ListAccounts operation"])

    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=_FakeSession()), \
            patch.object(session_utils, "rejected_credentials", return_value=""), \
            patch("kosty.cli.ai_commands._run_scan", aborted):
        result = CliRunner().invoke(cli, ["--config-file", "kosty.yaml", "ai", "audit", "--organization",
                                          "--output", "json"])
    assert result.exit_code == 1, result.output
    assert not [n for n in os.listdir(tmp_path) if n.startswith("kosty_ai_")]
    assert scans == ["Bedrock"]   # stops after the first service: the organization is the same


# --------------------------------------------------------------------------
# 3. Organizations unreachable / throttled: exit 5
# --------------------------------------------------------------------------

def test_org_failure_keeps_the_exception_type():
    """Bug: str(EndpointConnectionError) has no code in it ("Could not connect to
    the endpoint URL"): the recorded organization error could not map to 5."""
    from kosty.core.engine_scanner import EngineScanner
    org = MagicMock()
    org.list_accounts.side_effect = EndpointConnectionError(endpoint_url="https://organizations.us-east-1.amazonaws.com")
    session = MagicMock()
    session.client.return_value = org
    with patch.object(EngineScanner, "_load_plugins"):
        scanner = EngineScanner(True, ["us-east-1"], 2, session=session)
    assert asyncio.run(scanner._validate_organization_access()) is False
    assert "EndpointConnectionError" in scanner._org_failure_suffix()


@pytest.mark.parametrize("error,code", [
    ("organization: access validation failed: EndpointConnectionError: Could not connect to the endpoint URL", 5),
    ("organization: no account to scan: ClientError: An error occurred (TooManyRequestsException) when calling "
     "the ListAccounts operation", 5),
    ("organization: access validation failed: ClientError: An error occurred (AccessDeniedException) when "
     "calling the ListAccounts operation", 4),
    ("organization: access validation failed: ClientError: An error occurred (AWSOrganizationsNotInUseException) "
     "when calling the ListAccounts operation", 1),
])
def test_organization_errors_exit_codes(error, code):
    """Bug: a throttled ListAccounts exited 1 (only "failed outright" checks could
    give 5), while the same cause on one member account gave 5."""
    from kosty.core.exit_codes import exit_code_for_errors
    assert exit_code_for_errors([error]) == code


def test_profiles_organization_access_denied_exits_4(tmp_path, monkeypatch):
    """Bug: under --profiles the aborted organization scan became a failed profile
    (exit 1), while `audit --organization` with the same AccessDenied exits 4."""
    from kosty.cli import cli
    from kosty.core.engine_scanner import EngineScanner
    from kosty.providers.aws import session_utils
    monkeypatch.chdir(tmp_path)
    (tmp_path / "kosty.yaml").write_text("profiles:\n  orgp:\n    organization: true\n    regions: [us-east-1]\n")

    async def aborted(self):
        self.errors = ["organization: access validation failed: ClientError: An error occurred (AccessDenied) "
                       "when calling the ListAccounts operation"]
        return self.reporter

    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=_FakeSession()), \
            patch.object(session_utils, "rejected_credentials", return_value=""), \
            patch.object(EngineScanner, "_load_plugins"), patch.object(EngineScanner, "run_comprehensive_scan", aborted):
        result = CliRunner().invoke(cli, ["--config-file", "kosty.yaml", "audit", "--profiles"])
    assert result.exit_code == 4, result.output


# --------------------------------------------------------------------------
# 4. Dashboard: the report's errors are shown
# --------------------------------------------------------------------------

def _dashboard():
    with open(os.path.join(ROOT, "dashboard", "index.html"), encoding="utf-8") as fh:
        return fh.read()


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_dashboard_reads_the_report_errors():
    """Bug: the dashboard never read `errors`: an organization scan where two
    accounts could not be scanned showed "0 issues" with no warning."""
    text = _dashboard()
    start, end = text.index("// kosty:data-begin"), text.index("// kosty:data-end")
    reports = [
        {"results": {}, "summary": {"total_accounts": 1},
         "errors": ["111111111111: account not scanned: AccessDenied", "aws-iam-001 [us-east-1]: AccessDenied"]},
        {"results": {ACCOUNT_ID: []}},                                      # older report: no errors key
        {"profile": "p", "results": {}, "errors": ["organization: access validation failed"]},  # --profiles
    ]
    script = text[start:end] + f"console.log(JSON.stringify({json.dumps(reports)}.map(scanErrors)));"
    out = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    assert [len(e) for e in json.loads(out.stdout)] == [2, 0, 1]


def test_dashboard_renders_a_warning_banner():
    text = _dashboard()
    assert "scanErrors(data)" in text and "could not complete" in text


# --------------------------------------------------------------------------
# 5. Dependabot
# --------------------------------------------------------------------------

def test_dependabot_does_not_propose_python_runtime_upgrades():
    """A python:3.13-slim builder (what Dependabot proposes for 3.11-slim) builds,
    but the distroless debian12 runtime is Python 3.11: the image cannot import kosty.
    Those PRs can never pass; only digest updates of 3.11-slim are useful."""
    with open(os.path.join(ROOT, ".github", "dependabot.yml"), encoding="utf-8") as fh:
        config = yaml.safe_load(fh)
    docker = next(u for u in config["updates"] if u["package-ecosystem"] == "docker")
    ignored = {(i["dependency-name"], tuple(i.get("update-types", []))) for i in docker.get("ignore", [])}
    assert ("python", ("version-update:semver-major", "version-update:semver-minor")) in ignored
    assert all(u.get("open-pull-requests-limit", 5) >= 10 for u in config["updates"])
