"""Regression tests for lot 108 (3.13.1, 28th audit): interrupts during asyncio
scans, embedding, plugin rollback, YAML merges, tag rules, test gaps."""

import asyncio
import os
import signal
import threading
import time
from unittest.mock import patch

import pytest

from kosty.core import interrupts


# --------------------------------------------------------------------------
# 1. Ctrl-C / SIGTERM during an asyncio scan: tasks cancelled, no wait on the
#    AWS call in flight, KeyboardInterrupt (no "Task exception was never retrieved")
# --------------------------------------------------------------------------

def _kosty_handler():
    recorded = interrupts.reset()

    def handler(signum, frame):
        recorded.append(signum)
        if not interrupts.cancel_running_loop():
            signal.default_int_handler(signum, frame)
    return handler


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM])
def test_interrupt_during_asyncio_scan_does_not_wait(sig, caplog):
    blocker = threading.Event()

    async def scan():
        loop = asyncio.get_running_loop()
        call = loop.run_in_executor(None, blocker.wait, 30)   # an AWS call that hangs
        loop.call_later(0.2, os.kill, os.getpid(), sig)
        await call

    previous = signal.signal(sig, _kosty_handler())
    started = time.monotonic()
    try:
        with pytest.raises(KeyboardInterrupt):
            interrupts.run_async(scan())
    finally:
        signal.signal(sig, previous)
        blocker.set()
        interrupts.reset()
    assert time.monotonic() - started < 5
    assert "never retrieved" not in caplog.text


def test_second_interrupt_while_closing_is_absorbed():
    """Stress (lot 108): a second Ctrl-C during asyncio.run's shutdown cancelled
    the shutdown itself: RuntimeError "Event loop stopped before Future completed".
    Once a loop's scan is cancelled, later interrupts cancel nothing more."""
    loop = asyncio.new_event_loop()
    try:
        loop._kosty_cancelled = True
        with patch.object(asyncio, "_get_running_loop", return_value=loop), \
                patch.object(asyncio, "all_tasks") as all_tasks:
            assert interrupts.cancel_running_loop() is True
        all_tasks.assert_not_called()
    finally:
        loop.close()


def test_run_async_without_interrupt_waits_for_its_executor():
    interrupts.reset()
    done = []

    async def work():
        await asyncio.get_running_loop().run_in_executor(None, lambda: done.append(1))
        return 42
    assert interrupts.run_async(work()) == 42 and done == [1]


def test_every_asyncio_run_goes_through_run_async():
    import pathlib
    import re
    root = pathlib.Path(__file__).resolve().parent.parent / "kosty"
    offenders = [str(p) for p in root.rglob("*.py") if p.name != "interrupts.py"
                 and re.search(r"(?<![\w.])asyncio\.run\(", p.read_text(encoding="utf-8"))]
    assert offenders == []


# --------------------------------------------------------------------------
# 2. Embedding (restore_signals=True): SystemExit back, never os._exit
# --------------------------------------------------------------------------

def test_embedding_program_gets_system_exit_with_its_threads_alive():
    import kosty.cli as cli_module
    stop = threading.Event()
    host = threading.Thread(target=stop.wait, daemon=True)
    host.start()

    def scan(*args, **kwargs):
        os.kill(os.getpid(), signal.SIGINT)
        time.sleep(1)
    try:
        with patch.object(cli_module.cli, "main", side_effect=scan), \
                patch.object(os, "_exit", side_effect=AssertionError("os._exit")):
            with pytest.raises(SystemExit) as exc:
                cli_module.main(restore_signals=True)
        assert exc.value.code == 1
    finally:
        stop.set()


# --------------------------------------------------------------------------
# 3. Loader: a failing plugin keeps the checks of modules it imported;
#    SystemExit at import is an error
# --------------------------------------------------------------------------

def _plugin_tree(tmp_path, bad_source, package):
    (tmp_path / package).mkdir()
    (tmp_path / package / "__init__.py").write_text("")
    (tmp_path / package / "zz_good.py").write_text(
        "from kosty.core.registry import register_check\n"
        "@register_check(check_id='aws-good-001', service='Good', provider='aws', finding_type=None, description='x')\n"
        "def c(session, region, **kw):\n    return []\n")
    # (the loader skips files under 50 bytes)
    (tmp_path / package / "aa_bad.py").write_text("# a plugin that fails while it is imported\n" + bad_source)


def test_failing_plugin_keeps_checks_of_modules_it_imported(tmp_path, clean_registry, monkeypatch):
    from kosty.core.loader import PluginLoader
    monkeypatch.syspath_prepend(str(tmp_path))
    _plugin_tree(tmp_path, "import lot108a.zz_good\nraise RuntimeError('boom')\n", "lot108a")
    loader = PluginLoader()
    loader.load_directory(str(tmp_path))
    assert clean_registry.get_check("aws-good-001") is not None
    assert any("aa_bad.py" in e for e in loader.errors)


def test_plugin_exiting_at_import_is_an_error(tmp_path, clean_registry):
    from kosty.core.loader import PluginLoader
    _plugin_tree(tmp_path, "import sys\nsys.exit(0)\n", "lot108b")
    loader = PluginLoader()
    loader.load_directory(str(tmp_path))   # no SystemExit
    assert any("aa_bad.py" in e and "SystemExit" in e for e in loader.errors)
    assert clean_registry.get_check("aws-good-001") is not None


# --------------------------------------------------------------------------
# 4. YAML: a key overriding a merged one is not a duplicate; tag rule shapes
# --------------------------------------------------------------------------

def test_merge_override_is_not_a_duplicate(tmp_path, capsys):
    from kosty.core.config import ConfigManager
    (tmp_path / "kosty.yaml").write_text("base: &b {max_workers: 3}\ndefault:\n  <<: *b\n  max_workers: 7\n"
                                         "exclude:\n  tags:\n    - <<: {key: A, value: x}\n      value: y\n")
    manager = ConfigManager(config_file=str(tmp_path / "kosty.yaml"))
    assert "duplicate" not in capsys.readouterr().err.lower()
    assert manager.should_exclude_by_tags([{"Key": "A", "Value": "y"}])


def test_real_duplicates_still_warned(tmp_path, capsys):
    from kosty.core.config import ConfigManager
    (tmp_path / "kosty.yaml").write_text("default:\n  max_workers: 3\n  max_workers: 7\n")
    ConfigManager(config_file=str(tmp_path / "kosty.yaml"))
    assert "duplicate key 'max_workers'" in capsys.readouterr().err


@pytest.mark.parametrize("rule", ["{key: env, value: [prod, dev]}", "{key: env, value: {a: b}}", '{key: ""}',
                                  "{key: null}", "{key: [a, b]}"])
def test_tag_rules_that_never_match_are_refused(tmp_path, rule):
    from kosty.core.config import ConfigManager
    from kosty.core.exceptions import ConfigValidationError
    (tmp_path / "kosty.yaml").write_text(f"exclude:\n  tags:\n    - {rule}\n")
    with pytest.raises(ConfigValidationError, match="Tag exclusion"):
        ConfigManager(config_file=str(tmp_path / "kosty.yaml"))


# --------------------------------------------------------------------------
# 5. Test gaps found by mutation (lots 103 / 105)
# --------------------------------------------------------------------------

def test_rds015_one_category_is_not_enough():
    from tests.test_regress_lot107_security import _rds015, _sub
    assert _rds015([_sub(["failure"])])


@pytest.mark.parametrize("statements,admin", [
    ([{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"},
      {"Effect": "Allow", "Action": "iam:Create*", "Resource": "*"}], False),      # a part of iam:* only
    ([{"Effect": "Allow", "NotAction": ["iam:Put*", "iam:Attach*"], "Resource": "*"},
      {"Effect": "Allow", "Action": "iam:Put*", "Resource": "*"}], False),        # Attach* still excluded
    ([{"Effect": "Allow", "NotAction": "iam:Create*", "Resource": "*"},
      {"Effect": "Allow", "Action": "iam:*", "Resource": "*"}], True),
])
def test_split_administrator_needs_every_excluded_pattern(statements, admin):
    from tests.test_regress_lot20_security_high import _role
    from tests.test_regress_lot43_security import _iam_018
    result = _iam_018(_role("r", *statements))
    assert (result == ["Role has full administrator access (every escalation path)"]) is admin


def test_dashboard_overview_branches_on_the_profiles_summary():
    """The helper is tested with node (lot 105); the view must use it for both
    the notice and the overview body."""
    import pathlib
    html = (pathlib.Path(__file__).resolve().parent.parent / "dashboard" / "index.html").read_text(encoding="utf-8")
    assert "{isProfilesSummary(data) && (" in html
    assert ") : isProfilesSummary(data) ? (" in html
