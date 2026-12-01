"""Regression tests for lot 42 (3.13.1): packaging, docs and test gaps of the 7th audit."""

import json
import os
import re
import shutil
import subprocess
import sys

import pytest
import yaml

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def _workflow(name):
    return yaml.safe_load(_read(".github", "workflows", name))


# --------------------------------------------------------------------------
# 1. Windows source checkouts keep LF (the manifest hashes exact bytes)
# --------------------------------------------------------------------------

def test_gitattributes_forces_lf_for_hashed_files():
    """Bug: with core.autocrlf=true (Git for Windows default) *.py were checked out
    with CRLF: every plugin failed the integrity check, 0 checks loaded."""
    rules = _read(".gitattributes")
    for pattern in ("*.py", "*.sha256"):
        assert re.search(rf"^{re.escape(pattern)}\s+text eol=lf$", rules, re.M), pattern


def test_crlf_plugins_are_refused_without_the_attributes(tmp_path):
    """Why the attributes matter: the loader hashes bytes, CRLF changes them."""
    from kosty.core.loader import PluginLoader
    source = os.path.join(ROOT, "kosty", "providers", "aws", "services")
    shutil.copytree(source, tmp_path / "services", ignore=shutil.ignore_patterns("__pycache__"))
    target = tmp_path / "services" / "_age.py"
    target.write_bytes(target.read_bytes().replace(b"\n", b"\r\n"))
    loader = PluginLoader()
    loader._manifest = loader._load_manifest(str(tmp_path / "services"))
    loader._manifest_root = str(tmp_path / "services")
    assert loader._verify_plugin(str(tmp_path / "services" / "ec2" / "check_idle_instances.py"))
    assert not loader._verify_plugin(str(target))


# --------------------------------------------------------------------------
# 2. README Docker command runs as the user
# --------------------------------------------------------------------------

def test_readme_docker_command_reads_credentials_as_the_user():
    """Bug: `-v ~/.aws:/home/nonroot/.aws:ro` failed on Linux: the image runs as uid
    65532 and cannot read the user's 0600 credential files ("No AWS credentials")."""
    readme = _read("README.md")
    block = readme[readme.index("# Docker"):readme.index("# From source")]
    assert '--user "$(id -u):$(id -g)"' in block
    assert "~/.aws:/tmp/.aws:ro" in block and "-e HOME=/tmp" in block   # 3.13.1 iteration 2: SSO cache too
    assert "/home/nonroot/.aws" not in block


# --------------------------------------------------------------------------
# 3. CI gates and release guarantees
# --------------------------------------------------------------------------

def test_static_gate_covers_scripts_and_tests():
    runs = "\n".join(s.get("run", "") for s in _workflow("tests.yml")["jobs"]["test"]["steps"])
    assert "python scripts/check_static.py kosty scripts tests" in runs


def test_static_gate_fails_on_a_local_read_before_assignment(tmp_path):
    pytest.importorskip("pyflakes")
    (tmp_path / "bad.py").write_text("import os\n\ndef f():\n    os.getcwd()\n    os = 1\n    return os\n")
    out = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "check_static.py"), str(tmp_path / "bad.py")],
                         capture_output=True, text=True)
    assert out.returncode == 1, out.stdout


def test_docker_release_runs_the_test_suite_before_building():
    """A mutation replacing the docker-publish `test` job's pytest step survived."""
    docker = _workflow("docker-publish.yml")
    runs = "\n".join(s.get("run", "") for s in docker["jobs"]["test"]["steps"])
    assert "python -m pytest" in runs
    assert docker["jobs"]["build-and-push"]["needs"] == "test"


def test_dockerfile_checks_the_plugin_manifest_is_shipped():
    assert "plugins.sha256 missing from the image" in _read("Dockerfile")


def test_minimum_versions_job_pins_the_declared_lower_bounds():
    """A mutation dropping the minimum-versions pins survived: the job then tested
    the latest versions only."""
    runs = "\n".join(s.get("run", "") for s in _workflow("tests.yml")["jobs"]["minimum-versions"]["steps"])
    pyproject = _read("pyproject.toml")
    for name in ("click", "boto3", "PyYAML"):
        bound = re.search(rf'"{name}>=([\d.]+)"', pyproject).group(1)
        assert f"'{name}=={bound}'" in runs, name


# --------------------------------------------------------------------------
# 4. Dashboard: scanErrors of a --profiles summary; the banner condition
# --------------------------------------------------------------------------

@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_scan_errors_of_a_profiles_summary():
    """A mutation removing the object branch of scanErrors (the --profiles summary
    keeps errors per profile) survived."""
    text = _read("dashboard", "index.html")
    start, end = text.index("// kosty:data-begin"), text.index("// kosty:data-end")
    summary = {"profiles": {}, "errors": {"prod": {"profile": "prod", "status": "error", "error": "AccessDenied"}}}
    out = subprocess.run(["node", "-e", text[start:end] + f"console.log(JSON.stringify(scanErrors({json.dumps(summary)})));"],
                         capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    assert json.loads(out.stdout) == ["prod: AccessDenied"]


def test_banner_shows_for_a_single_error():
    """A mutation `incomplete.length > 1` survived (the banner hid one error)."""
    assert "{incomplete.length > 0 && (" in _read("dashboard", "index.html")


# --------------------------------------------------------------------------
# 5. bedrock-004 fallback: an approved (tagged) role is not shadow AI
# --------------------------------------------------------------------------

@pytest.mark.parametrize("tags,flagged", [([{"Key": "ai-project", "Value": "chatbot"}], False), ([], True)])
def test_bedrock_004_fallback_respects_approval_tags(tags, flagged):
    """Only `{"Tags": []}` was ever stubbed on the fallback path: a mutation flagging
    approved roles survived."""
    from kosty.providers.aws.services.bedrock.check_shadow_ai import check_shadow_ai
    aws = StubbedAWS()
    iam = aws.stub("iam")
    iam.add_client_error("get_account_authorization_details", "AccessDenied",
                         expected_params={"Filter": ["User", "Role", "Group", "LocalManagedPolicy"]})
    role = {"RoleName": "ml", "RoleId": "AROAXXXXXXXXXXXXXXXXX", "Path": "/",
            "Arn": f"arn:aws:iam::{ACCOUNT_ID}:role/ml", "CreateDate": "2024-01-01T00:00:00Z"}
    iam.add_response("list_roles", {"Roles": [role]})
    iam.add_response("list_role_policies", {"PolicyNames": ["p"]}, {"RoleName": "ml"})
    iam.add_response("get_role_policy", {"RoleName": "ml", "PolicyName": "p", "PolicyDocument": json.dumps(
        {"Statement": [{"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": "*"}]})},
        {"RoleName": "ml", "PolicyName": "p"})
    iam.add_response("list_attached_role_policies", {"AttachedPolicies": []}, {"RoleName": "ml"})
    iam.add_response("list_role_tags", {"Tags": tags}, {"RoleName": "ml"})
    with aws:
        findings = check_shadow_ai(session=aws.session, region=aws.region)
    assert bool(findings) is flagged


# --------------------------------------------------------------------------
# 6. Docs drift
# --------------------------------------------------------------------------

def test_architecture_says_permission_errors_are_contained():
    assert "re-raised by `handle_check_error`" not in _read("docs", "ARCHITECTURE_V3.md")


def test_release_notes_links_resolve():
    notes = _read("docs", "RELEASE_NOTES.md")
    for target in re.findall(r"\]\((?!https?://|#)([^)]+)\)", notes):
        assert os.path.exists(os.path.join(ROOT, "docs", target.split("#")[0])), target


def test_multi_profile_guide_shows_the_report_summary():
    assert '"summary": {"total_accounts"' in _read("docs", "MULTI_PROFILE_GUIDE.md")
