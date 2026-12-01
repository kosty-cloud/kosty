"""Regression tests for lot 49 (3.13.1, iteration 3): docs, CI and dashboard of the 9th audit."""

import json
import os
import shutil
import subprocess

import pytest
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


# --------------------------------------------------------------------------
# 1. The lock script can take updates
# --------------------------------------------------------------------------

def test_lock_script_passes_its_arguments_to_pip_compile():
    """Bug: pip-compile keeps the pins already in its output file: the script said
    it took updates into the image but both locks came out byte-identical."""
    script = _read("scripts", "update_docker_requirements.sh")
    commands = script.split("uvx ")[1:]
    assert len(commands) == 2 and all('"$@"' in command for command in commands)
    assert "--upgrade" in script   # how to take updates, in the header


# --------------------------------------------------------------------------
# 2. README Docker: ~/.aws writable (SSO / aws login token refresh)
# --------------------------------------------------------------------------

def test_readme_docker_mount_lets_botocore_refresh_tokens():
    """Bug: ~/.aws mounted read-only: botocore writes a refreshed SSO / aws login
    token back to its cache, which raised PermissionError in the container."""
    readme = _read("README.md")
    block = readme[readme.index("# Docker"):readme.index("# From source")]
    assert "-v ~/.aws:/tmp/.aws " in block and "/tmp/.aws:ro" not in block


# --------------------------------------------------------------------------
# 3. Dashboard helpers: type filter, cost/security split, largest saving
# --------------------------------------------------------------------------

def _node(script):
    text = _read("dashboard", "index.html")
    code = text[text.index("// kosty:data-begin"):text.index("// kosty:data-end")]
    out = subprocess.run(["node", "-e", code + script], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_dashboard_views_count_only_their_type():
    """Replacing the type filter of getItems by `true` survived: the Security view
    counted cost findings too (12 -> 23 on the demo report)."""
    demo = _read("dashboard", "demo_full_audit.json")
    stats = _node(f"const d = {demo};"
                  "console.log(JSON.stringify([getStats(d, 'security').total, getStats(d, 'cost').total,"
                  " getStats(d, 'all').total]));")
    security, cost, every = stats
    assert security > 0 and cost > 0 and security + cost == every


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_dashboard_keeps_cost_and_security_cards_of_one_service_apart():
    report = {"scan_timestamp": "x", "results": {"1": [
        {"AccountId": "1", "Region": "r", "Service": "EC2", "ResourceId": "i-1", "type": "cost", "severity": "low",
         "monthly_savings": 5},
        {"AccountId": "1", "Region": "r", "Service": "EC2", "ResourceId": "i-2", "type": "security",
         "severity": "high"}]}}
    groups = _node(f"const d = {json.dumps(report)};"
                   "console.log(JSON.stringify(getGroupedIssues(d, 'all').map(g => g.count)));")
    assert groups == [1, 1]


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_dashboard_attributes_a_shared_volume_to_the_largest_saving():
    """Keeping the first saving instead of the largest survived: the header said
    $10 but the savings-by-service chart showed EC2 $4."""
    report = {"scan_timestamp": "x", "results": {"1": [
        {"AccountId": "1", "Region": "r", "Service": "EC2", "ResourceId": "i-1", "type": "cost", "severity": "low",
         "monthly_savings": 4, "priced_volumes": {"vol-1": 4}},
        {"AccountId": "1", "Region": "r", "Service": "EBS", "ResourceId": "vol-1", "type": "cost", "severity": "low",
         "monthly_savings": 10}]}}
    total, by_service = _node(f"const d = {json.dumps(report)};"
                              "console.log(JSON.stringify([getStats(d, 'cost').totalMonthlySavings,"
                              " getSavingsByService(d)]));")
    assert total == 10 and by_service == {"labels": ["EBS"], "values": [10]}


# --------------------------------------------------------------------------
# 4. The "tag matches __version__" guards are executed
# --------------------------------------------------------------------------

def _step(workflow, job, name):
    steps = yaml.safe_load(_read(".github", "workflows", workflow))["jobs"][job]["steps"]
    return next(s["run"] for s in steps if s.get("name") == name)


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash needed")
@pytest.mark.parametrize("workflow,job", [("publish.yml", "test"), ("docker-publish.yml", "build-and-push")])
@pytest.mark.parametrize("tag,ok", [("v{version}", True), ("v0.0.1", False)])
def test_tag_must_match_the_package_version(workflow, job, tag, ok, tmp_path):
    import sys
    from kosty import __version__
    script = _step(workflow, job, "Tag matches the package version")
    # The step calls `python`: some interpreters only ship `python3`.
    (tmp_path / "python").symlink_to(sys.executable)
    env = dict(os.environ, GITHUB_REF_NAME=tag.format(version=__version__), PYTHONPATH=ROOT,
               PATH=str(tmp_path) + os.pathsep + os.environ.get("PATH", ""))
    result = subprocess.run(["bash", "-e", "-c", script], cwd=ROOT, env=env, capture_output=True, text=True)
    assert (result.returncode == 0) is ok, result.stdout + result.stderr
    if not ok:
        assert "does not match" in result.stdout   # failed on the version, not on a missing command


# --------------------------------------------------------------------------
# 5. Docs
# --------------------------------------------------------------------------

def test_tests_readme_lists_every_ci_python():
    assert "3.10 → 3.14" in _read("tests", "README.md")


def test_minimum_versions_comment_points_at_pyproject():
    assert "setup.py accepts" not in _read(".github", "workflows", "tests.yml")


def test_exit_1_covers_plugins_refused_by_the_integrity_check():
    reference = _read("docs", "CLI_REFERENCE.md")
    assert "refused plugins (strict mode)" not in reference
