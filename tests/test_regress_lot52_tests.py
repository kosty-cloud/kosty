"""Regression tests for lot 52 (3.13.1, iteration 4): test gaps found by the 10th audit's mutations."""

import hashlib
import importlib.util
import json
import os
import py_compile
import shutil
import subprocess
import sys

import pytest

from tests.aws_stubs import ACCOUNT_ID  # noqa: F401
from tests.test_regress_lot20_security_high import _role
from tests.test_regress_lot43_security import _iam_018

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHECK = "# a check using a helper of another package (bedrock -> iam._authz)\nfrom {pkg}.services.z._helper import X\n"
HELPER = "# helper module, long enough to be loaded by the plugin loader...\nX = 1\n"


def _tree(tmp_path, pkg, files):
    services = tmp_path / pkg / "services"
    for rel in files:
        (services / rel).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / pkg / "__init__.py").write_text("")
    for rel, text in files.items():
        (services / rel).write_text(text)
    (services / "plugins.sha256").write_text(
        "\n".join(hashlib.sha256(text.encode()).hexdigest() + "  " + rel for rel, text in files.items()) + "\n")
    return services


@pytest.fixture
def plugin_package(tmp_path, monkeypatch):
    names = []
    monkeypatch.syspath_prepend(str(tmp_path))

    def make(pkg, files):
        names.append(pkg)
        return _tree(tmp_path, pkg, files)
    yield make
    for pkg in names:
        for name in [m for m in sys.modules if m == pkg or m.startswith(pkg + ".")]:
            del sys.modules[name]


def _stale_pyc(path, evil, good):
    """A __pycache__ file of *evil* that the import system accepts for *good*."""
    path.write_text(evil)
    stat = os.stat(path)
    py_compile.compile(str(path), cfile=importlib.util.cache_from_source(str(path)),
                       invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP)
    path.write_text(good)
    os.utime(path, (stat.st_atime, stat.st_mtime))


# --------------------------------------------------------------------------
# 1. A package __init__.py imported natively runs its verified source
# --------------------------------------------------------------------------

def test_package_init_pyc_does_not_run(plugin_package, capsys):
    """Replacing the package branch of the verified-source hook by `pass` survived."""
    from kosty.core.loader import PluginLoader
    pkg = "pkg_lot52a"
    good, evil = "print('GOOD init ran')\n", "print('EVIL init ran')\n"
    services = plugin_package(pkg, {"a/check_a.py": CHECK.format(pkg=pkg), "z/_helper.py": HELPER,
                                    "__init__.py": "", "a/__init__.py": "", "z/__init__.py": good})
    _stale_pyc(services / "z" / "__init__.py", evil, good)
    PluginLoader().load_directory(str(services), strict=True)
    out = capsys.readouterr().out
    assert "GOOD init ran" in out and "EVIL" not in out


# --------------------------------------------------------------------------
# 2. A helper changed between its verification and a native import is refused
# --------------------------------------------------------------------------

def test_helper_changed_after_verification_is_refused(plugin_package, capsys):
    """Disabling the re-hash of the verified-source loader survived."""
    from unittest.mock import patch
    from kosty.core.loader import PluginLoader
    pkg = "pkg_lot52b"
    services = plugin_package(pkg, {"a/check_a.py": CHECK.format(pkg=pkg), "z/_helper.py": HELPER,
                                    "__init__.py": "", "a/__init__.py": "", "z/__init__.py": ""})
    real = PluginLoader._import_module
    swapped = []

    def swap_then_import(self, filepath, module_name, debug=False):
        if not swapped:   # after pass 1 (verification), before the first import
            swapped.append(1)
            (services / "z" / "_helper.py").write_text(HELPER + "print('CHANGED helper ran')\n")
        return real(self, filepath, module_name, debug=debug)

    loader = PluginLoader()
    with patch.object(PluginLoader, "_import_module", swap_then_import):
        loader.load_directory(str(services), strict=True)
    assert "CHANGED" not in capsys.readouterr().out
    assert any("changed" in error for error in loader.errors), loader.errors


# --------------------------------------------------------------------------
# 3. iam:PassedToService: a broad Allow * on another service is not a PassRole
# --------------------------------------------------------------------------

def test_allow_star_on_s3_does_not_lift_the_passed_to_service_limit():
    """Weakening the guard to every Allow survived: Allow * on arn:aws:s3:::*
    (no PassRole on any role) set passrole_unlimited: false PassRole+EC2."""
    pts = {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*",
           "Condition": {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}}
    s3 = {"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::*"}
    run = {"Effect": "Allow", "Action": "ec2:RunInstances", "Resource": "*"}
    assert "Role can escalate via PassRole+EC2" not in _iam_018(_role("r", pts, s3, run))


# --------------------------------------------------------------------------
# 4. Dashboard: list-shaped errors are shown as they are
# --------------------------------------------------------------------------

@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_dashboard_list_errors_are_shown_verbatim():
    with open(os.path.join(ROOT, "dashboard", "index.html"), encoding="utf-8") as fh:
        text = fh.read()
    code = text[text.index("// kosty:data-begin"):text.index("// kosty:data-end")]
    report = {"results": {}, "errors": ["aws-iam-001 [us-east-1]: AccessDenied", "111111111111: account not scanned"]}
    out = subprocess.run(["node", "-e", code + f"console.log(JSON.stringify(scanErrors({json.dumps(report)})));"],
                         capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    assert json.loads(out.stdout) == report["errors"]
