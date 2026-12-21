"""Regression tests for lot 111 (3.13.1, 29th audit): asyncio scans off the
main thread, nothing written after an interrupt, coroutine closed, an
interrupt never ends in 0, plugin rollback by registering module, YAML merges."""

import asyncio
import inspect
import io
import os
import signal
import threading
import time
from unittest.mock import patch

import pytest

from kosty.core import interrupts


def test_interrupt_during_synchronous_code_in_a_coroutine():
    """Bug (lot 108): the organization paginator runs synchronously inside the
    coroutine; cancelling tasks did not stop it (36-76 s)."""
    async def scan():
        time.sleep(30)   # a synchronous AWS call that hangs

    previous = signal.signal(signal.SIGINT, signal.default_int_handler)
    timer = threading.Timer(0.3, os.kill, (os.getpid(), signal.SIGINT))
    started = time.monotonic()
    timer.start()
    try:
        with pytest.raises(KeyboardInterrupt):
            interrupts.run_async(scan())
    finally:
        timer.cancel()
        signal.signal(signal.SIGINT, previous)
    assert time.monotonic() - started < 5


def test_nothing_written_after_an_interrupt(tmp_path):
    from kosty.core.reporter import _write_with_hash
    interrupts.INTERRUPTED.append(signal.SIGINT)
    with pytest.raises(KeyboardInterrupt):
        _write_with_hash("{}", str(tmp_path / "report.json"))
    assert not list(tmp_path.iterdir())


def test_coroutine_closed_when_interrupted_before_start():
    async def scan():
        return 1
    coro = scan()
    with patch.object(threading.Thread, "start", side_effect=KeyboardInterrupt):
        with pytest.raises(KeyboardInterrupt):
            interrupts.run_async(coro)
    assert inspect.getcoroutinestate(coro) == inspect.CORO_CLOSED


def test_swallowed_interrupt_still_stops_the_scan():
    """Bug: a Ctrl-C swallowed by a finalizer let the scan finish with rc 0."""
    async def scan():
        await asyncio.sleep(30)
    interrupts.INTERRUPTED.append(signal.SIGINT)   # recorded, no KeyboardInterrupt raised
    started = time.monotonic()
    with pytest.raises(KeyboardInterrupt):
        interrupts.run_async(scan())
    assert time.monotonic() - started < 5


def test_interrupted_run_never_exits_0():
    import kosty.cli as cli_module

    def scan(*args, **kwargs):
        interrupts.INTERRUPTED.append(signal.SIGINT)
        raise SystemExit(0)
    with patch.object(cli_module.cli, "main", side_effect=scan):
        with pytest.raises(SystemExit) as exc:
            cli_module.main(restore_signals=True)
    assert exc.value.code == 1


def test_embedding_starts_clean_after_an_interrupt():
    import kosty.cli as cli_module

    def scan(*args, **kwargs):
        os.kill(os.getpid(), signal.SIGINT)
        time.sleep(1)
    with patch.object(cli_module.cli, "main", side_effect=scan):
        with pytest.raises(SystemExit):
            cli_module.main(restore_signals=True)
    assert interrupts.INTERRUPTED == []


# --------------------------------------------------------------------------
# Loader rollback by the registering module
# --------------------------------------------------------------------------

def _tree(tmp_path, package, bad, good=True):
    (tmp_path / package).mkdir()
    (tmp_path / package / "__init__.py").write_text("")
    if good:
        (tmp_path / package / "zz_good.py").write_text(
            "from kosty.core.registry import register_check\n"
            "@register_check(check_id='aws-good-001', service='Good', provider='aws', finding_type=None, description='x')\n"
            "def c(session, region, **kw):\n    return []\n")
    (tmp_path / package / "aa_bad.py").write_text("# a plugin that fails while it is imported\n" + bad)


def test_partial_and_foreign_functions_are_rolled_back(tmp_path, clean_registry):
    from kosty.core.loader import PluginLoader
    _tree(tmp_path, "lot111a", "import functools, json\nfrom kosty.core.registry import register_check\n"
          "def f(session, region, **kw):\n    return []\n"
          "register_check(check_id='aws-part-001', service='P', provider='aws', finding_type=None,"
          " description='x')(functools.partial(f))\n"
          "register_check(check_id='aws-json-001', service='P', provider='aws', finding_type=None,"
          " description='x')(json.dumps)\n"
          "raise RuntimeError('boom')\n", good=False)
    PluginLoader().load_directory(str(tmp_path))
    assert clean_registry.get_check("aws-part-001") is None
    assert clean_registry.get_check("aws-json-001") is None


def test_check_of_an_imported_module_survives_its_failed_override(tmp_path, clean_registry, monkeypatch):
    from kosty.core.loader import PluginLoader
    monkeypatch.syspath_prepend(str(tmp_path))
    _tree(tmp_path, "lot111b", "import lot111b.zz_good\nfrom kosty.core.registry import register_check\n"
          "@register_check(check_id='aws-good-001', service='Good', provider='aws', finding_type=None, description='x')\n"
          "def c(session, region, **kw):\n    return []\nraise RuntimeError('boom')\n")
    with pytest.warns(UserWarning, match="Duplicate check_id"):
        PluginLoader().load_directory(str(tmp_path))
    entry = clean_registry.get_check("aws-good-001")
    assert entry is not None and entry["func"].__module__ == "lot111b.zz_good"


# --------------------------------------------------------------------------
# YAML merges
# --------------------------------------------------------------------------

def _load(text, capsys):
    from kosty.core.config import _load_yaml_warning_duplicates
    data = _load_yaml_warning_duplicates(io.StringIO(text), "k.yaml")
    return data, capsys.readouterr().err


def test_typed_keys_brought_by_a_merge_stay_text(capsys):
    """Bug (lot 108): with the anchor deeper than the merge, keys became 123456789012 / False."""
    data, _ = _load("templates:\n  t1: &t1\n    123456789012: {regions: [us-east-1]}\n    no: {regions: [eu-west-1]}\n"
                    "profiles:\n  <<: *t1\n", capsys)
    assert set(data["profiles"]) == {"123456789012", "no"}
    assert set(data["templates"]["t1"]) == {"123456789012", "no"}


def test_duplicates_in_a_merged_mapping_are_warned(capsys):
    _, err = _load("profiles:\n  p1:\n    <<: &c {max_workers: 3, max_workers: 5}\n  p2:\n    <<: *c\n", capsys)
    assert err.count("duplicate key 'max_workers'") == 1
