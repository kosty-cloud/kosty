"""Regression tests: what the wheel and the Docker image ship.

Bugs:
- the Dockerfile did not copy MANIFEST.in, so the image had no
  plugins.sha256 and `strict_plugins: true` refused every check;
- find_packages() had no exclude, so the wheel installed a top-level `tests`
  package into site-packages;
- `python -m kosty` failed (no kosty/__main__.py).

The wheel is built offline (--no-build-isolation, --no-deps) into tmp_path.
"""

import pathlib
import os
import re
import subprocess
import sys
import zipfile

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))


def _copy_ignore(dest):
    """copytree ignore callable: the build leftovers, and *dest* itself and every
    folder that contains it. With `pytest --basetemp` inside the tree, dest is
    under ROOT and copying it into itself recursed until the disk was full."""
    import shutil
    target = os.path.realpath(dest)
    leftovers = shutil.ignore_patterns("build", "*.egg-info", "__pycache__", ".pytest_cache")

    def ignore(directory, names):
        holds_dest = {name for name in names
                      if (target + os.sep).startswith(os.path.realpath(os.path.join(directory, name)) + os.sep)}
        return set(leftovers(directory, names)) | holds_dest
    return ignore


def _clean_source_tree(dest):
    """Copy the git-tracked files to *dest* (a stale ./build dir must not leak in)."""
    import shutil
    listed = subprocess.run(["git", "-C", ROOT, "ls-files", "-z"], capture_output=True, text=True)
    if listed.returncode != 0:
        # Not a git checkout (sdist, git archive): copy the tree, so the build
        # leaves no build/ or kosty.egg-info/ in it.
        shutil.copytree(ROOT, dest, dirs_exist_ok=True, ignore=_copy_ignore(dest))
        return str(dest)
    for rel in filter(None, listed.stdout.split("\0")):
        src = os.path.join(ROOT, rel)
        if os.path.isfile(src):
            os.makedirs(os.path.dirname(os.path.join(dest, rel)), exist_ok=True)
            shutil.copy2(src, os.path.join(dest, rel))
    # Files added in the working tree but not committed yet are part of the build too.
    untracked = subprocess.run(["git", "-C", ROOT, "ls-files", "-z", "--others", "--exclude-standard",
                                "kosty", "setup.py", "pyproject.toml", "MANIFEST.in"],
                               capture_output=True, text=True)
    for rel in filter(None, untracked.stdout.split("\0")):
        os.makedirs(os.path.dirname(os.path.join(dest, rel)), exist_ok=True)
        shutil.copy2(os.path.join(ROOT, rel), os.path.join(dest, rel))
    return str(dest)


@pytest.fixture(scope="module")
def wheel(tmp_path_factory):
    out = tmp_path_factory.mktemp("wheel")
    src = _clean_source_tree(tmp_path_factory.mktemp("src"))
    result = subprocess.run(
        [sys.executable, "-m", "pip", "wheel", "--no-deps", "--no-build-isolation", "--disable-pip-version-check",
         "-q", "-w", str(out), src],
        capture_output=True, text=True)
    if result.returncode != 0:
        # Skipped only when the build tools are missing (offline, no
        # build isolation); a broken setup.py / pyproject.toml must fail.
        import importlib.util
        missing = [m for m in ("setuptools", "wheel") if importlib.util.find_spec(m) is None]
        if missing:
            pytest.skip(f"not installed: {', '.join(missing)}")
        pytest.fail(f"the wheel does not build:\n{result.stderr.strip()[-2000:]}")
    wheels = list(out.glob("kosty-*.whl"))
    assert len(wheels) == 1
    return zipfile.ZipFile(wheels[0])


def test_wheel_ships_the_plugin_manifest(wheel):
    assert "kosty/providers/aws/services/plugins.sha256" in wheel.namelist()


def test_wheel_does_not_install_a_tests_package(wheel):
    assert not [n for n in wheel.namelist() if n.startswith("tests/")]


def test_wheel_manifest_lists_every_shipped_plugin(wheel):
    manifest = wheel.read("kosty/providers/aws/services/plugins.sha256").decode()
    listed = {line.split(None, 1)[1].lstrip('*') for line in manifest.splitlines() if line.strip()}
    prefix = "kosty/providers/aws/services/"
    shipped = {n[len(prefix):] for n in wheel.namelist()
               if n.startswith(prefix) and n.endswith(".py") and not os.path.basename(n).startswith("__")}
    assert shipped <= listed


def test_dockerfile_copies_manifest_before_install():
    dockerfile = pathlib.Path(os.path.join(ROOT, "Dockerfile")).read_text(encoding="utf-8")
    install = dockerfile.index("pip wheel --no-cache-dir --no-deps --no-build-isolation")
    copied = re.search(r"^COPY [^\n]*\bMANIFEST\.in\b", dockerfile, re.M)
    assert copied and copied.start() < install


def test_python_dash_m_kosty_works():
    result = subprocess.run([sys.executable, "-m", "kosty", "--version"], capture_output=True, text=True, cwd=ROOT)
    assert result.returncode == 0, result.stderr
    assert "version" in result.stdout.lower()
