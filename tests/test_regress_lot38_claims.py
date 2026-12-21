"""Regression tests for lot 38 (3.13.1): what 3.13.0 claimed and did not fully do (7th audit).

- the Docker image installs a hash-locked build backend too (no build isolation)
  and ships without pip / setuptools;
- each smoke-tested platform has its own cache scope, which the push reads;
- `latest` only moves for the highest stable version on main;
- CLI_REFERENCE lists the global options once, under "Global Parameters";
- configuration warnings are de-duplicated per file, not per message;
- per-service and `kosty ai` reports are named after the scanned account ('org'
  for an organization scan) and carry `errors`.
"""

import pathlib
import json
import os
import re
import shutil
import subprocess
from unittest.mock import patch

import pytest
import yaml
from click.testing import CliRunner

from kosty.core.models import Finding, FindingType, ScanResult, Severity

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ACCOUNT = "123456789012"


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def _steps(job="build-and-push"):
    return yaml.safe_load(_read(".github", "workflows", "docker-publish.yml"))["jobs"][job]["steps"]


# --------------------------------------------------------------------------
# 1. Docker build backend locked, no pip in the image
# --------------------------------------------------------------------------

def test_docker_build_backend_is_hash_locked():
    """Bug: `pip install --no-deps .` used build isolation: setuptools / wheel /
    packaging came from PyPI unpinned and unhashed at every build."""
    dockerfile = _read("Dockerfile")
    assert "--require-hashes -r requirements-build.txt" in dockerfile
    assert "--no-build-isolation" in dockerfile
    lock = _read("requirements-build.txt")
    for name in ("setuptools", "wheel"):
        block = re.search(rf"^{name}==\S+ \\\n((?:\s+--hash=sha256:\w+ ?\\?\n?)+)", lock, re.M)
        assert block, name


def test_docker_image_ships_without_pip():
    """pip 24.0 and setuptools were left in /opt/venv (flagged by scanners)."""
    assert "pip uninstall --yes pip setuptools wheel" in _read("Dockerfile")


# --------------------------------------------------------------------------
# 2. One cache scope per platform
# --------------------------------------------------------------------------

def test_smoke_builds_have_their_own_cache_scope_and_the_push_reads_them():
    """Bug: with the default gha scope the arm64 export overwrote the amd64 cache,
    so the push rebuilt amd64 instead of reusing the smoke-tested layers."""
    steps = {s.get("name", ""): s for s in _steps()}
    amd = steps["Build image for the smoke test (amd64)"]["with"]
    arm = steps["Build image for the smoke test (arm64)"]["with"]
    assert "scope=amd64" in amd["cache-to"] and "scope=amd64" in amd["cache-from"]
    assert "scope=arm64" in arm["cache-to"] and "scope=arm64" in arm["cache-from"]
    push = steps["Build and push"]["with"]
    assert "scope=amd64" in push["cache-from"] and "scope=arm64" in push["cache-from"]
    assert "cache-to" not in push   # the tested scopes are not overwritten by the push


# --------------------------------------------------------------------------
# 3. `latest` only for the highest stable version
# --------------------------------------------------------------------------

def _on_main_script():
    return next(s["run"] for s in _steps() if s.get("id") == "on_main")


@pytest.mark.skipif(shutil.which("git") is None or shutil.which("bash") is None, reason="git and bash needed")
@pytest.mark.parametrize("released,expected", [("v1.1.0", "true"), ("v1.0.0", "false")])
def test_latest_only_moves_for_the_highest_stable_tag(tmp_path, released, expected):
    """Bug: every tag cut on main passed the rule: re-running the v3.12.1 workflow
    after 3.13.0 would have moved `latest` back to 3.12.1."""
    def git(*args):
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True,
                       env=dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                                GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid"))
    git("init", "-q")
    shas = {}
    for tag in ("v1.0.0", "v1.1.0"):
        git("commit", "-q", "--allow-empty", "-m", tag)
        git("tag", tag)
        shas[tag] = subprocess.run(["git", "rev-parse", "HEAD"], cwd=tmp_path, capture_output=True,
                                   text=True).stdout.strip()
    git("tag", "v2.0.0-rc1")                      # a prerelease is never "highest stable"
    git("update-ref", "refs/remotes/origin/main", "HEAD")
    output = tmp_path / "out"
    env = dict(os.environ, GITHUB_SHA=shas[released], GITHUB_REF_NAME=released, GITHUB_OUTPUT=str(output))
    subprocess.run(["bash", "-e", "-c", _on_main_script()], cwd=tmp_path, env=env, check=True)
    assert output.read_text(encoding="utf-8").strip() == f"on_main={expected}"


# --------------------------------------------------------------------------
# 4. CLI_REFERENCE: global options once
# --------------------------------------------------------------------------

def test_cli_reference_lists_global_options_once():
    """Bug: 3.13.0 added --cross-account-role / --org-admin-account-id /
    --allow-outside-cwd to the `kosty audit` options, where they already were,
    instead of the Global Parameters list."""
    text = _read("docs", "CLI_REFERENCE.md")
    audit = text[text.index("kosty audit [OPTIONS]"):text.index("**Examples:**", text.index("kosty audit [OPTIONS]"))]
    glob = text[text.index("### Global Parameters"):text.index("---", text.index("### Global Parameters"))]
    for option in ("--cross-account-role", "--org-admin-account-id", "--allow-outside-cwd"):
        assert audit.count(f"`{option}") == 1, option
        assert glob.count(f"`{option}") == 1, option


# --------------------------------------------------------------------------
# 5. Configuration warnings once per file
# --------------------------------------------------------------------------

def test_config_warnings_are_per_file_not_per_message(tmp_path, monkeypatch, capsys):
    """Bug: the de-duplication key was the message, which holds the relative path:
    the same typo in two kosty.yaml of two directories was warned about once."""
    from kosty.core.config import ConfigManager
    for name in ("a", "b"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "kosty.yaml").write_text("default:\n  max_worker: 3\n")
    for name in ("a", "b", "a"):
        monkeypatch.chdir(tmp_path / name)
        ConfigManager(config_file="kosty.yaml")
    assert capsys.readouterr().err.count("unknown key") == 2


# --------------------------------------------------------------------------
# 6. Report names and errors: per-service and `kosty ai`
# --------------------------------------------------------------------------

class _FakeSession:
    region_name = "us-east-1"

    def get_credentials(self):
        return object()


def _finding(account):
    return Finding(check_id="aws-ec2-001", service="EC2", resource_id="i-1", region="us-east-1",
                   account_id=account, issue="x", severity=Severity.HIGH, finding_type=FindingType.COST)


def _run(tmp_path, monkeypatch, args, result):
    from kosty.cli import cli
    from kosty.providers.aws import session_utils
    monkeypatch.chdir(tmp_path)
    (tmp_path / "kosty.yaml").write_text("default:\n  regions: [us-east-1]\n")
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=_FakeSession()), \
            patch.object(session_utils, "rejected_credentials", return_value=""), \
            patch.object(session_utils, "get_account_id", return_value=ACCOUNT), \
            patch("kosty.cli.utils._run_scan", return_value=result), \
            patch("kosty.cli.ai_commands._run_scan", return_value=result):
        CliRunner().invoke(cli, ["--config-file", "kosty.yaml"] + args)
    [name] = [n for n in os.listdir(tmp_path) if n.endswith(".json")]
    return name, json.loads(pathlib.Path(tmp_path / name).read_text(encoding="utf-8"))


@pytest.mark.parametrize("args,prefix", [
    (["ec2", "audit", "--output", "json"], "kosty_EC2_"),
    (["ai", "audit", "--output", "json"], "kosty_ai_"),
])
def test_clean_scan_report_is_named_after_the_scanned_account(tmp_path, monkeypatch, args, prefix):
    """Bug: clean per-service and AI reports were kosty_*_unknown_*.json; the AI
    JSON even had results {"unknown": []}, shown as an account named "unknown"."""
    name, data = _run(tmp_path, monkeypatch, args, ScanResult())
    assert name.startswith(f"{prefix}{ACCOUNT}_"), name
    assert "unknown" not in json.dumps(data["results"])


@pytest.mark.parametrize("args,prefix", [
    (["ec2", "audit", "--organization", "--output", "json"], "kosty_EC2_org_"),
    (["ai", "audit", "--organization", "--output", "json"], "kosty_ai_org_"),
])
def test_organization_report_is_named_org_and_carries_errors(tmp_path, monkeypatch, args, prefix):
    """Bug: an organization report whose findings sat in one account was named after
    it; per-service / AI reports had no `errors`, so the dashboard banner never
    showed for an account that was not scanned."""
    result = ScanResult(findings=[_finding("111111111111")],
                        errors=["222222222222: account not scanned: AccessDenied"])
    name, data = _run(tmp_path, monkeypatch, args, result)
    assert name.startswith(prefix), name
    assert any("222222222222" in e for e in data["errors"])
