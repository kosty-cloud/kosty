"""Offline tests: strict plugin loading refuses everything without a readable manifest.

Plugin files live under tmp_path in a directory without __init__.py, so they
load under the synthetic kosty_plugins prefix and never touch the real
check registry entries. No AWS call.
"""

import sys

from kosty.core.loader import PluginLoader
from kosty.core.registry import registry

PLUGIN = (
    "from kosty.core.registry import register_check\n"
    "from kosty.core.models import FindingType\n"
    "@register_check(check_id='aws-test-strict-001', service='Test', provider='aws',\n"
    "                finding_type=FindingType.SECURITY)\n"
    "def check(session, region, **kwargs):\n"
    "    return []\n"
)


def _plugin_dir(tmp_path, name):
    directory = tmp_path / name
    directory.mkdir()
    (directory / "check_strict.py").write_text(PLUGIN)
    return directory


def _cleanup():
    registry._checks.pop("aws-test-strict-001", None)
    for module in [m for m in sys.modules if m.startswith("kosty_plugins.check_strict")]:
        del sys.modules[module]


def test_strict_without_manifest_loads_nothing(tmp_path):
    """strict=True and no plugins.sha256: no plugin loads and an error is recorded."""
    _cleanup()
    directory = _plugin_dir(tmp_path, "no_manifest")
    loader = PluginLoader()
    try:
        loaded = loader.load_directory(str(directory), strict=True)

        assert loaded == 0
        assert registry.get_check("aws-test-strict-001") is None
        assert any("plugins.sha256" in e and "strict" in e for e in loader.errors)
    finally:
        _cleanup()


def test_strict_with_unreadable_manifest_loads_nothing(tmp_path):
    """strict=True and a manifest that cannot be read: refused, with both errors recorded."""
    _cleanup()
    directory = _plugin_dir(tmp_path, "bad_manifest")
    (directory / "plugins.sha256").mkdir()  # a directory: open() fails
    loader = PluginLoader()
    try:
        loaded = loader.load_directory(str(directory), strict=True)

        assert loaded == 0
        assert registry.get_check("aws-test-strict-001") is None
        assert any("Failed to read manifest" in e for e in loader.errors)
        assert any("strict" in e for e in loader.errors)
    finally:
        _cleanup()


def test_permissive_without_manifest_still_loads(tmp_path):
    """Default (strict=False) keeps loading without a manifest, with a warning."""
    _cleanup()
    directory = _plugin_dir(tmp_path, "permissive")
    loader = PluginLoader()
    try:
        loaded = loader.load_directory(str(directory), strict=False)

        assert loaded == 1
        assert registry.get_check("aws-test-strict-001") is not None
        assert any("no plugins.sha256" in w for w in loader.warnings)
    finally:
        _cleanup()
