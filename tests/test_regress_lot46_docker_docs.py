"""Regression tests for lot 46 (3.13.1, iteration 2): Docker, CI and docs of the 8th audit."""

import os
import re
import shutil
import subprocess

import pytest
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def _steps(workflow, job):
    return yaml.safe_load(_read(".github", "workflows", workflow))["jobs"][job]["steps"]


# --------------------------------------------------------------------------
# 1. README Docker command: HOME for SSO caches, reports kept in the current directory
# --------------------------------------------------------------------------

def test_readme_docker_command_sets_home_and_mounts_the_current_directory():
    """Bug: with --user, HOME in the container is / : the SSO token cache (~/.aws/sso)
    was not found, and reports were written to /tmp inside a --rm container."""
    readme = _read("README.md")
    block = readme[readme.index("# Docker"):readme.index("# From source")]
    assert "-e HOME=/tmp" in block and "~/.aws:/tmp/.aws" in block
    assert '"$PWD:/work"' in block and "-w /work" in block


# --------------------------------------------------------------------------
# 2. The image smoke test loads the plugins and checks there is no pip
# --------------------------------------------------------------------------

@pytest.mark.parametrize("workflow,job,step", [
    ("docker-publish.yml", "build-and-push", "Smoke test the image"),
    ("tests.yml", "docker-build", "Smoke test the image"),
])
def test_smoke_test_runs_the_checks(workflow, job, step):
    """Bug: without credentials `ec2 audit` exits 3 before any plugin is loaded:
    a tampered plugin, a missing manifest or a plugin import error passed."""
    run = next(s["run"] for s in _steps(workflow, job) if s.get("name") == step)
    assert "--network none" in run and "AWS_ACCESS_KEY_ID=" in run
    # STS unreachable stops before the scan (exit 5, lot 183): the plugins are loaded on
    # their own, strict (verified against plugins.sha256), and must all load
    assert 'test "$code" -eq 5' in run and "AWS STS could not be reached" in run
    assert "_ensure_plugins_loaded(strict=True)" in run and "registry.count < 100" in run
    assert "plugin loader" in run and "Refused" in run
    # and the checks run offline, STS answered by a fake one inside the container (lot 183 review)
    checks = run[run.index("scripts/smoke_image_checks.py:/tmp/smoke.py:ro"):]
    assert '/tmp/smoke.py' in checks and 'test "$code" -eq 5' in checks
    assert 'grep -q "could not complete" checks.log' in checks
    assert 'if grep -qE "plugin loader|Refused" checks.log; then exit 1; fi' in checks
    assert "find_spec" in run                            # no pip / setuptools in the image


# --------------------------------------------------------------------------
# 3. `latest`: only strict semver tags are releases
# --------------------------------------------------------------------------

@pytest.mark.skipif(shutil.which("git") is None or shutil.which("bash") is None, reason="git and bash needed")
@pytest.mark.parametrize("released,expected", [("v2.0.0", "true"), ("v2.0.0rc1", "false")])
def test_latest_ignores_pep440_prerelease_tags(tmp_path, released, expected):
    """Bug: `grep -v -e '-'` only dropped dashed tags: v2.0.0rc1 (the PEP 440 form the
    tag == __version__ check requires) sorted after v2.0.0 and took `latest`."""
    script = next(s["run"] for s in _steps("docker-publish.yml", "build-and-push") if s.get("id") == "on_main")
    env_git = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")

    def git(*args):
        return subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True, text=True, env=env_git)

    git("init", "-q")
    git("commit", "-q", "--allow-empty", "-m", "a")
    git("tag", "v2.0.0")
    git("tag", "v2.0.0rc1")
    git("update-ref", "refs/remotes/origin/main", "HEAD")
    sha = git("rev-parse", "HEAD").stdout.strip()
    output = tmp_path / "out"
    subprocess.run(["bash", "-e", "-c", script], cwd=tmp_path, check=True,
                   env=dict(os.environ, GITHUB_SHA=sha, GITHUB_REF_NAME=released, GITHUB_OUTPUT=str(output)))
    assert output.read_text(encoding="utf-8").strip() == f"on_main={expected}"


# --------------------------------------------------------------------------
# 4. The locks match pyproject
# --------------------------------------------------------------------------

def _specs(lines):
    return sorted(line.strip().lower() for line in lines if line.strip() and not line.strip().startswith("#"))


def test_requirement_files_match_pyproject_declarations():
    """Nothing tied requirements.txt / requirements-build.in to pyproject: bumping
    one side left the suite green and the image built with the other."""
    pyproject = _read("pyproject.toml")
    deps = re.search(r"^dependencies = \[(.*?)\]", pyproject, re.S | re.M).group(1)
    build = re.search(r"^requires = \[(.*?)\]", pyproject, re.S | re.M).group(1)
    as_list = lambda block: _specs(re.findall(r'"([^"]+)"', block))  # noqa: E731
    assert as_list(deps) == _specs(_read("requirements.txt").splitlines())
    assert as_list(build) == _specs(_read("requirements-build.in").splitlines())


@pytest.mark.parametrize("lock,source", [("requirements-docker.txt", "requirements.txt"),
                                         ("requirements-build.txt", "requirements-build.in")])
def test_locked_versions_satisfy_the_declared_ranges(lock, source):
    from packaging.requirements import Requirement
    pins = dict(re.findall(r"^([A-Za-z0-9_.-]+)==([^\s\\]+)", _read(lock), re.M))
    pins = {name.lower(): version for name, version in pins.items()}
    for line in _specs(_read(source).splitlines()):
        requirement = Requirement(line)
        assert requirement.name.lower() in pins, requirement.name
        assert requirement.specifier.contains(pins[requirement.name.lower()]), (requirement, pins[requirement.name.lower()])


# --------------------------------------------------------------------------
# 5. Docs and sdist
# --------------------------------------------------------------------------

def test_tests_readme_says_permission_errors_are_contained():
    assert "re-raised by `handle_check_error`" not in " ".join(_read("tests", "README.md").split())


def test_release_notes_static_gate_wording_is_accurate():
    notes = _read("docs", "RELEASE_NOTES.md")
    section = notes[:notes.index("## Version 3.13.0")]
    assert "locals read before assignment" not in section


def test_sdist_ships_the_lock_script_and_tests_readme():
    manifest = _read("MANIFEST.in")
    assert re.search(r"^recursive-include scripts .*\*\.sh", manifest, re.M)
    assert re.search(r"^include .*tests/README\.md", manifest, re.M)
