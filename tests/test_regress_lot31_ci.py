"""Regression tests for lot 31: GitHub Actions major updates (Dependabot PRs #54-#58).

- metadata-action v6 changed how `#` is read inside list inputs: the tag
  rules carry no comment lines (the explanation sits above the step);
- the Docker actions and base images used to run only at release time: the
  image is now built and run on every PR, with the same actions, never pushed.
"""

import os

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _workflow(name):
    with open(os.path.join(ROOT, ".github", "workflows", name), encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def _steps(workflow, job):
    return _workflow(workflow)["jobs"][job]["steps"]


def test_metadata_inputs_hold_no_comment_lines():
    for workflow, job in (("docker-publish.yml", "build-and-push"), ("tests.yml", "docker-build")):
        for step in _steps(workflow, job):
            if "docker/metadata-action" in step.get("uses", ""):
                for key in ("tags", "flavor"):
                    lines = str(step["with"].get(key, "")).splitlines()
                    assert not [line for line in lines if line.strip().startswith("#")], (workflow, key)


def test_pull_requests_build_and_run_the_image_without_pushing():
    steps = _steps("tests.yml", "docker-build")
    build = next(s for s in steps if "docker/build-push-action" in s.get("uses", ""))
    assert build["with"]["load"] is True and build["with"]["push"] is False
    smoke = next(s for s in steps if s.get("name") == "Smoke test the image")
    assert "--version" in smoke["run"] and 'test "$code" -eq 3' in smoke["run"]
    assert not any("docker/login-action" in s.get("uses", "") for s in steps)


def test_pr_job_uses_the_release_job_action_versions():
    """The PR job proves nothing unless it runs the very actions the release uses."""
    def pins(workflow, job):
        return {s["uses"].split("@")[0]: s["uses"] for s in _steps(workflow, job) if "docker/" in s.get("uses", "")}
    release, pr = pins("docker-publish.yml", "build-and-push"), pins("tests.yml", "docker-build")
    for action, pin in pr.items():
        assert release[action] == pin, action
