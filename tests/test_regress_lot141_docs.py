"""Regression tests for lot 141 (3.13.1): the 3.13.1 upgrade notes compare with 3.13.0
(not with an earlier state of the 3.13.1 cycle), and every count of the IAM actions the
3.13.0 policy did not grant is the upgrade notes' count."""

import re

from tests.test_regress_lot133_docs import _iam_bullet_3131, _read, _stated_count
from tests.test_regress_lot137_docs import _flat, _notes_and_bullets, _section_3131


def test_every_count_of_the_new_iam_actions_matches_the_upgrade_notes():
    """Bug: the "Docs:" bullet said the upgrade notes name 10 IAM actions; they name 13. That
    bullet records lot 133's change: it says "every IAM action", not a count each later lot
    rewrote (lot 179 review); any count of them stated elsewhere is the upgrade notes'."""
    section = _flat(_section_3131())
    counts = [int(n) for n in re.findall(r'(\d+) IAM actions the 3\.13\.0 policy did not grant', section)]
    assert set(counts) <= {_stated_count(_iam_bullet_3131())}
    assert '- **Docs:** the upgrade notes above name every IAM action the 3.13.0 policy did not grant' in section


def test_exit_code_notes_describe_3130_behaviour():
    """Bug: the upgrade notes said 3.13.0 `kosty audit` exited 5 with one region down
    (it exited 0: the 5 existed only inside the 3.13.1 cycle), and that a refused connection
    already gave 5 (in 3.13.0, endpoints refusing while STS answered gave 0; only a run
    that could not reach STS either gave 5)."""
    notes = _flat(_notes_and_bullets()[0])
    assert '`kosty audit` too: it exited 5' not in notes
    assert 'a refused connection already gave 5' not in notes
    assert ('5xx, throttling or refusing the connection while STS answers): it exited 0' in notes
            and 'only a run that could not reach STS either, no network at all, exited 5' in notes)
    # the bullet further down describes the cycle (lot 136): there a refused connection gave 5
    assert 'a refused connection already gave 5' in _flat(_read('docs', 'RELEASE_NOTES.md').split(
        '**Exit code 5 when AWS answered nothing:**', 1)[1][:400])
