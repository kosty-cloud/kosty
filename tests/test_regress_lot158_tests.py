"""Regression tests for lot 158 (3.13.1): the 3.10 suite hang (a MagicMock shared by the engine's threads)."""

import itertools
import os
import re
import threading
from unittest import mock
from unittest.mock import MagicMock

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# --------------------------------------------------------------------------
# 1. A MagicMock magic method is configured before another thread can call it
# --------------------------------------------------------------------------

def _outcome(use, parent):
    try:
        return use(parent)
    except Exception as exc:   # an unconfigured __len__ / __bool__ returns a MagicMock: TypeError
        return type(exc).__name__


@pytest.mark.parametrize("name,use,expected", [
    # unconfigured, __iter__ returned a MagicMock whose __next__ never raises StopIteration
    ("__iter__", lambda parent: list(itertools.islice(parent, 5)), []),
    ("__len__", len, 0),
    ("__bool__", bool, True),
    ("__contains__", lambda parent: "x" in parent, False),
])
def test_a_magic_method_is_configured_before_another_thread_can_call_it(name, use, expected):
    """Bug: the 3.10 suite hung for 45+ minutes (55 GB, the GC walking the heap)
    in `kosty audit --profiles` over a MagicMock session. MagicMock creates a
    magic method on first use and publishes it on the class BEFORE setting its
    return value / side effect: a second engine thread iterating the same shared
    mock (every check's `client.describe_x()['Key']` is one object) in that window
    got a MagicMock iterator that never ends, each step recorded in mock_calls.
    Expected (tests/conftest.py): configured first, then published."""
    parent = MagicMock()
    other = {}
    original = mock._set_return_value

    def configure(owner, method, entry):
        # another thread uses the magic method while this one is creating it
        if owner is parent and entry == name and "result" not in other:
            other["result"] = None
            thread = threading.Thread(target=lambda: other.__setitem__("result", _outcome(use, parent)))
            thread.start()
            thread.join(10)
        return original(owner, method, entry)

    with mock.patch.object(mock, "_set_return_value", configure):
        mine = _outcome(use, parent)
    assert (mine, other["result"]) == (expected, expected)


def test_a_magic_method_keeps_its_mock_behaviour():
    """The reordered creation changes nothing else: the magic method is a child
    mock recorded in mock_calls, its return value / side effect can be set."""
    parent = MagicMock()
    assert list(itertools.islice(parent, 5)) == [] and len(parent) == 0 and bool(parent) is True
    assert parent.__iter__.called and isinstance(parent.__iter__, MagicMock)
    assert "name='mock.__iter__'" in repr(parent.__iter__)
    assert mock.call.__iter__() in parent.mock_calls and mock.call.__len__() in parent.mock_calls
    parent.__iter__.return_value = iter([1, 2])
    parent.__len__.return_value = 7
    parent.__getitem__.side_effect = KeyError
    assert list(itertools.islice(parent, 5)) == [1, 2] and len(parent) == 7
    with pytest.raises(KeyError):
        parent["k"]
    assert hash(parent) == object.__hash__(parent) and str(parent).startswith("<MagicMock")
    assert parent.__iter__ is parent.__iter__   # created once, then kept
    with pytest.raises(AssertionError, match=r"Expected: __len__\(3\)"):
        parent.__len__.assert_called_with(3)   # named in assertion messages


# --------------------------------------------------------------------------
# 2. A stuck test dumps every thread's stack
# --------------------------------------------------------------------------

def test_a_stuck_test_dumps_the_stacks():
    """The hang printed nothing for 45 minutes: pytest's faulthandler_timeout is
    set for every run (CI, local), so a test still running after it dumps the
    stacks of all threads (and the run goes on). Above the slowest test (~12 s)."""
    with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as handle:
        text = handle.read()
    section = text.split("[tool.pytest.ini_options]", 1)[1].split("\n[", 1)[0]
    found = re.search(r"^faulthandler_timeout\s*=\s*(\d+)\s*$", section, re.M)
    assert found and 60 <= int(found.group(1)) <= 600, section


def test_elb_rules_marker_given_twice_does_not_loop_forever():
    """Review of lot 158: public exposure followed DescribeRules' NextMarker with no
    repeated-marker guard (iter_pages and botocore's paginators have one): a page
    repeating its marker looped forever. Now the rules are "unknown" and the error
    is recorded."""
    from unittest.mock import MagicMock
    from kosty.providers.aws.error_utils import collect_contained_errors
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    elb = MagicMock()
    elb.describe_rules.side_effect = [{"Rules": [], "NextMarker": "same"}] * 3 + [AssertionError("looped")]
    listener = {"Protocol": "HTTP", "ListenerArn": "l",
                "DefaultActions": [{"Type": "redirect", "RedirectConfig": {"Protocol": "HTTPS"}}]}
    with collect_contained_errors("t", "us-east-1") as errors:
        assert PublicExposureService._serves_in_clear(elb, listener) is None
    assert elb.describe_rules.call_count == 2
    assert len(errors.messages) == 1 and "marker 'same' twice" in errors.messages[0]
    # distinct markers are still followed to the end
    elb = MagicMock()
    elb.describe_rules.side_effect = [{"Rules": [], "NextMarker": "a"}, {"Rules": [], "NextMarker": "b"},
                                      {"Rules": [{"Actions": [{"Type": "forward"}]}]}]
    assert PublicExposureService._serves_in_clear(elb, listener) is True
