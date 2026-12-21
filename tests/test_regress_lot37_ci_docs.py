"""Regression tests for lot 37 (3.13.0): Docker, CI, test gaps and docs of the 6th audit."""

import json
import os
import re
import shutil
import subprocess
import sys
from unittest.mock import patch

import pytest
import yaml

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def _workflow(name):
    return yaml.safe_load(_read(".github", "workflows", name))


def _steps(workflow, job):
    return _workflow(workflow)["jobs"][job]["steps"]


# --------------------------------------------------------------------------
# 1. The pushed image is built from the tested inputs
# --------------------------------------------------------------------------

def test_docker_dependencies_are_pinned_by_hash():
    """Bug: the image installed requirements.txt (lower bounds only): the push could
    resolve other boto3 / botocore / PyYAML versions than the smoke-tested build."""
    dockerfile = _read("Dockerfile")
    assert "--require-hashes -r requirements-docker.txt" in dockerfile
    assert "--no-deps --no-build-isolation" in dockerfile   # the build backend is locked too (3.13.1)
    lock = _read("requirements-docker.txt")
    pins = re.findall(r"^([A-Za-z0-9_.-]+)==", lock, re.M)
    for requirement in re.findall(r"^([A-Za-z0-9_.-]+)", _read("requirements.txt"), re.M):
        assert requirement.lower() in {p.lower() for p in pins}, requirement
    blocks = re.split(r"\n(?=[A-Za-z])", lock)
    assert all("--hash=sha256:" in block for block in blocks if re.match(r"[A-Za-z0-9_.-]+==", block))


def test_every_platform_is_smoke_tested_before_the_push():
    """Bug: arm64 was never run, only built and pushed."""
    steps = _steps("docker-publish.yml", "build-and-push")
    names = [s.get("name", "") for s in steps]
    platforms = {s["with"]["platforms"] for s in steps if s.get("name", "").startswith("Build image for the smoke test")}
    assert platforms == {"linux/amd64", "linux/arm64"}
    smoke = steps[names.index("Smoke test the image")]["run"]
    assert "kosty:smoke-arm64" in smoke and "kosty:smoke " in smoke + " "
    push = steps[names.index("Build and push")]
    assert set(push["with"]["platforms"].split(",")) == platforms
    assert names.index("Smoke test the image") < names.index("Build and push")


# --------------------------------------------------------------------------
# 2. CI guarantees that no test held
# --------------------------------------------------------------------------

def test_release_workflows_run_the_tests_and_check_the_version():
    """Each of these could be removed with the suite still green (6th audit)."""
    docker = _workflow("docker-publish.yml")
    assert docker["jobs"]["build-and-push"]["needs"] == "test"
    for workflow, job in (("docker-publish.yml", "build-and-push"), ("publish.yml", "test")):
        runs = "\n".join(s.get("run", "") for s in _steps(workflow, job))
        assert "does not match kosty.__version__" in runs and "exit 1" in runs, workflow
    publish = _workflow("publish.yml")
    assert publish["jobs"]["deploy"]["needs"] == "test"
    runs = "\n".join(s.get("run", "") for s in _steps("publish.yml", "test"))
    assert "git diff --exit-code kosty/providers/aws/services/plugins.sha256" in runs
    assert "python -m pytest" in runs


def test_ci_keeps_its_gates():
    runs = "\n".join(s.get("run", "") for s in _steps("tests.yml", "test"))
    assert "python scripts/check_iam_policy.py" in runs
    assert "python scripts/check_static.py" in runs
    assert "generate_cli_reference.py --check" in runs
    floor = re.search(r"--cov-fail-under=(\d+)", runs)
    assert floor and int(floor.group(1)) >= 84


# --------------------------------------------------------------------------
# 3. Static gate: Python's own syntax-error wording, missing paths
# --------------------------------------------------------------------------

@pytest.mark.parametrize("source", ["def f(:\n    pass\n", 'x = "abc\n', "x = (1,\n", "def f():\nreturn 1\n"])
def test_static_gate_fails_on_any_syntax_error(tmp_path, source):
    """Bug: the gate matched words ("syntax", "unexpected indent"); Python 3.10+
    messages such as "'(' was never closed" or "unterminated string literal" passed."""
    pytest.importorskip("pyflakes")
    (tmp_path / "bad.py").write_text(source)
    out = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "check_static.py"), str(tmp_path / "bad.py")],
                         capture_output=True, text=True)
    assert out.returncode == 1, out.stdout


def test_static_gate_fails_on_a_missing_path(tmp_path):
    pytest.importorskip("pyflakes")
    out = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "check_static.py"), str(tmp_path / "nope")],
                         capture_output=True, text=True)
    assert out.returncode == 1


# --------------------------------------------------------------------------
# 4. bedrock-011 / bedrock-012 finding paths
# --------------------------------------------------------------------------

def _bedrock(check_name, rows):
    import importlib
    module = importlib.import_module(f"kosty.providers.aws.services.bedrock.{check_name}")
    func = {"check_premium_model_sizing": "check_premium_model_for_simple_tasks",
            "check_batch_eligible": "check_on_demand_batch_eligible"}[check_name]
    aws = StubbedAWS()
    aws.stub("bedrock").add_response("get_model_invocation_logging_configuration", {
        "loggingConfig": {"cloudWatchConfig": {"logGroupName": "/bedrock/invocations",
                                               "roleArn": f"arn:aws:iam::{ACCOUNT_ID}:role/r"}}}, {})
    aws.stub("logs")
    table = [[{"field": k, "value": str(v)} for k, v in row.items()] for row in rows]
    aws.bedrock_in_use()
    with aws, patch.object(module, "run_query", return_value=table):
        return [f.resource_id for f in getattr(module, func)(session=aws.session, region=aws.region, deep=True)]


@pytest.mark.parametrize("row,flagged", [
    ({"modelId": "anthropic.claude-sonnet-4-5-20250929-v1:0", "sumIn": 100000, "avgOut": 80, "nIn": 500, "nOut": 500, "n": 500}, True),
    ({"modelId": "anthropic.claude-sonnet-4-5-20250929-v1:0", "sumIn": 1000000, "avgOut": 80, "nIn": 500, "nOut": 500, "n": 500}, False),
    ({"modelId": "anthropic.claude-sonnet-4-5-20250929-v1:0", "sumIn": 100000, "avgOut": 800, "nIn": 500, "nOut": 500, "n": 500}, False),
    ({"modelId": "anthropic.claude-sonnet-4-5-20250929-v1:0", "sumIn": 10000, "avgOut": 80, "nIn": 50, "nOut": 50, "n": 50}, False),
    ({"modelId": "anthropic.claude-3-haiku-20240307-v1:0", "sumIn": 100000, "avgOut": 80, "nIn": 500, "nOut": 500, "n": 500}, False),
])
def test_bedrock_011_premium_model_for_short_prompts(row, flagged):
    """No test reached the bedrock-011 finding (mutations of its thresholds survived)."""
    assert bool(_bedrock("check_premium_model_sizing", [row])) is flagged


@pytest.mark.parametrize("row,flagged", [
    ({"modelId": "anthropic.claude-3-haiku-20240307-v1:0", "peak": 400, "perActiveHour": 20}, True),
    ({"modelId": "anthropic.claude-3-haiku-20240307-v1:0", "peak": 40, "perActiveHour": 2}, False),     # peak at or below 50 req/h
    ({"modelId": "anthropic.claude-3-haiku-20240307-v1:0", "peak": 400, "perActiveHour": 0}, False),
])
def test_bedrock_012_burst_pattern(row, flagged):
    assert bool(_bedrock("check_batch_eligible", [row])) is flagged


# --------------------------------------------------------------------------
# 5. Dashboard: per-service organization reports
# --------------------------------------------------------------------------

@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_dashboard_groups_a_per_service_org_report_by_account():
    """A per-service report has a flat results list; grouping it by account was
    untested (replacing AccountId by a constant survived)."""
    text = _read("dashboard", "index.html")
    start, end = text.index("// kosty:data-begin"), text.index("// kosty:data-end")
    report = {"service": "ec2", "results": [
        {"AccountId": ACCOUNT_ID, "service": "EC2", "ResourceId": "i-1", "type": "cost", "monthly_savings": 1},
        {"AccountId": "210987654321", "service": "EC2", "ResourceId": "i-2", "type": "cost", "monthly_savings": 2}]}
    script = text[start:end] + (f"const d = {json.dumps(report)};"
                                "console.log(JSON.stringify([accountCount(d), Object.keys(normalizeData(d).results).sort()]));")
    out = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    assert json.loads(out.stdout) == [2, sorted([ACCOUNT_ID, "210987654321"])]


# --------------------------------------------------------------------------
# 6. Docs
# --------------------------------------------------------------------------

def test_cli_reference_says_every_command_accepts_output_all():
    """CLI_REFERENCE said `all` was accepted by `kosty audit` and `kosty --all` only;
    every command accepts it since 3.11.0."""
    assert "`kosty --all` only" not in _read("docs", "CLI_REFERENCE.md")


def test_readme_links_work_on_pypi():
    """PyPI renders the README without the repository: relative links and images broke."""
    readme = _read("README.md")
    relative = re.findall(r"\]\((?!https?://|#|mailto:)([^)]+)\)", readme)
    relative += re.findall(r'src="(?!https?://)([^"]+)"', readme)
    assert relative == []


def test_demo_reports_have_the_current_report_fields():
    for name in ("demo_full_audit.json",):
        data = json.loads(_read("dashboard", name))
        assert "accounts_with_findings" in data["summary"] and "errors" in data, name


def test_no_unreferenced_config_at_the_repo_root():
    assert not os.path.exists(os.path.join(ROOT, "kosty_test_profiles.yaml"))
