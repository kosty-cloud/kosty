"""Regression tests of lot 164 (audit 41, release notes measured against 3.13.0).

3.13.1 was built by many fix lots, and some upgrade notes and bullets gave a state of an
earlier lot as "3.13.0" or as the old behaviour:
- iam-012 in 3.13.0 read no Deny statement and no `Federated` principal, yet the notes said
  "no finding in 3.13.0" for `Allow {"AWS": "*"} sts:*` + `Deny {"AWS": "*"} sts:*` unless the
  organization and for `Allow "*" sts:AssumeRole*` with Denies (both CRITICAL in 3.13.0), "(it
  was HIGH)" for a `Federated` list (no finding in 3.13.0), "as for the Federated principals in
  3.13.0", and listed `Allow "*" sts:AssumeRoleWithWebIdentity` + `Deny "*" sts:AssumeRole`
  unless the organization as a new CRITICAL (already CRITICAL in 3.13.0);
- save_to: "U+0647 U+064E U+200D is accepted (it exited 2 ...)" and "`save_to: "~/reports"` with
  HOME on a network share ...: it hung forever" (3.13.0 accepted every segment and wrote
  `./~/reports/`); the save_to exceptions ended "Anything else is refused" before the Arabic
  ZWJ and the prepended concatenation marks, accepted a few lines further;
- "per-service findings ... no longer print" the "Pricing basis:" line, which 3.13.0 never
  printed;
- DOCUMENTATION.md said the Snapshots service finds public snapshots (ebs-005 does).

The iam-012 cases are a table (trust policy, 3.13.0 result, current result, the words naming
the case in the notes): the current result is checked on the code, the 3.13.0 one on the
v3.13.0 tag's own code when the checkout has it, and every sentence of the 3.13.1 section
naming a case must not contradict its 3.13.0 result.
"""
import json
import os
import re
import shutil
import subprocess
import sys

import pytest

from tests.aws_stubs import ACCOUNT_ID
from tests.test_regress_lot149_security import OTHER, _iam012

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

ORG_NOT = {'StringNotEquals': {'aws:PrincipalOrgID': 'o-abc123def4'}}
GITHUB = f'arn:aws:iam::{ACCOUNT_ID}:oidc-provider/token.actions.githubusercontent.com'
EKS = f'arn:aws:iam::{ACCOUNT_ID}:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/ABCDEF0123456789'


def _stmt(effect, principal, action, condition=None):
    stmt = {'Effect': effect, 'Principal': principal, 'Action': action}
    if condition is not None:
        stmt['Condition'] = condition
    return stmt


def _allow(principal, action, condition=None):
    return _stmt('Allow', principal, action, condition)


def _deny(principal, action, condition=None):
    return _stmt('Deny', principal, action, condition)


# (case, trust policy statements, iam-012 in 3.13.0, iam-012 now, words naming the case in the
# 3.13.1 notes: each must be found, and no sentence holding them may contradict the 3.13.0 result)
CASES = [
    ('Allow {"AWS": "*"} sts:* + Deny {"AWS": "*"} sts:* unless the organization',
     [_allow({'AWS': '*'}, 'sts:*'), _deny({'AWS': '*'}, 'sts:*', ORG_NOT)], ['critical'], [],
     ['`Allow {"AWS": "*"} sts:*` + `Deny {"AWS": "*"}']),
    ('Allow "*" sts:AssumeRole* + Deny "*" SAML / web identity + Deny "*" sts:AssumeRole unless the organization',
     [_allow('*', 'sts:AssumeRole*'), _deny('*', ['sts:AssumeRoleWithSAML', 'sts:AssumeRoleWithWebIdentity']),
      _deny('*', 'sts:AssumeRole', ORG_NOT)], ['critical'], [],
     ['`Allow "*" sts:AssumeRole*` with a `Deny "*"`']),
    ('Allow "*" sts:* + Deny {"AWS": "*"} sts:* unless the organization',
     [_allow('*', 'sts:*'), _deny({'AWS': '*'}, 'sts:*', ORG_NOT)], ['critical'], ['critical'],
     ['`Allow "*" sts:*` with a Deny on `{"AWS": "*"}` unless the organization']),
    ('Allow "*" web identity + Deny "*" sts:AssumeRole unless the organization',
     [_allow('*', 'sts:AssumeRoleWithWebIdentity'), _deny('*', 'sts:AssumeRole', ORG_NOT)],
     ['critical'], ['critical'],
     ['`Allow "*" sts:AssumeRoleWithWebIdentity` + `Deny "*" sts:AssumeRole`',
      '`Allow "*" sts:AssumeRoleWithWebIdentity` (CRITICAL on its own) plus `Deny "*" sts:AssumeRole`']),
    ('Allow "*" sts:AssumeRole + Deny "*" sts:AssumeRole',
     [_allow('*', 'sts:AssumeRole'), _deny('*', 'sts:AssumeRole')], ['critical'], [],
     ['`Allow "*" sts:AssumeRole` + `Deny "*" sts:AssumeRole` (no condition)']),
    ('Allow "*" sts:* pinned by aws:PrincipalAccount alone',
     [_allow('*', 'sts:*', {'StringEquals': {'aws:PrincipalAccount': OTHER}})], [], ['critical'],
     ['`aws:PrincipalAccount` alone is CRITICAL']),
    ('Allow "*" sts:AssumeRole pinned by aws:SourceIp + Deny {"AWS": "*"} unless another account',
     [_allow('*', 'sts:AssumeRole', {'IpAddress': {'aws:SourceIp': '203.0.113.0/24'}}),
      _deny({'AWS': '*'}, 'sts:AssumeRole', {'StringNotEquals': {'aws:PrincipalAccount': OTHER}})],
     [], ['high'],
     ['`Allow "*"` + `IpAddress aws:SourceIp` + `Deny {"AWS": "*"}` unless `aws:PrincipalAccount`']),
    ('Federated [EKS, GitHub], nothing pinned',
     [_allow({'Federated': [EKS, GITHUB]}, 'sts:AssumeRoleWithWebIdentity')], [], ['critical'],
     ['open EKS provider listed before an open GitHub one',
      '`{"Federated": [<EKS provider>, <GitHub provider>]}`']),
    ('Federated GitHub requiring aws:PrincipalOrgID',
     [_allow({'Federated': GITHUB}, 'sts:AssumeRoleWithWebIdentity',
             {'StringEquals': {'aws:PrincipalOrgID': 'o-abc123def4'}})], [], [],
     ['`Allow {"Federated": <GitHub>}`']),
    ('another account without ExternalId, then Principal "*"',
     [_allow({'AWS': f'arn:aws:iam::{OTHER}:root'}, 'sts:AssumeRole'), _allow('*', 'sts:AssumeRole')],
     ['high'], ['critical'],
     ['trusting another account without ExternalId (HIGH) and, in another statement']),
]

# What a sentence says of 3.13.0's result.
_SAYS_NONE = re.compile(r'no finding in 3\.13\.0|no finding before\b|3\.13\.0 gave no finding')
_SAYS_REPORTED = re.compile(r'(?:CRITICAL|HIGH),? (?:in|as in) 3\.13\.0|\(it was (?:HIGH|CRITICAL)\)'
                            r'|3\.13\.0 reported|3\.13\.0 said (?:HIGH|CRITICAL)')


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def _flat(text):
    return re.sub(r'\s+', ' ', text)


def _section_3131():
    return _read('docs', 'RELEASE_NOTES.md').split('\n## Version 3.13.1 ', 1)[1].split('\n## Version ', 1)[0]


def _notes():
    return _section_3131().split('\n### Upgrade notes', 1)[1].split('\n### ', 1)[0]


def _bullets(text):
    """Every bullet of *text* (a top-level or nested "- " item), whitespace collapsed."""
    return [_flat(b).strip() for b in re.split(r'(?:^|\n)\s*- ', text) if b.strip()]


def _sentences(text):
    """The sentences of every bullet of *text*."""
    return [s for b in _bullets(text) for s in re.split(r'(?<=\.)\s+(?=[A-Z`(*"])', b)]


def _clause_end(bullet, start):
    """End of the clause starting at *start* in *bullet*. Outside parentheses a clause ends at a
    sentence end or a semicolon; a case named inside parentheses ("(`A` ...: no finding;
    CRITICAL in 3.13.0)") keeps its clause to the closing parenthesis, semicolons included."""
    enclosed = bullet.count('(', 0, start) > bullet.count(')', 0, start)
    depth = 0
    for i in range(start, len(bullet)):
        char = bullet[i]
        if char == '(':
            depth += 1
        elif char == ')':
            depth -= 1
            if depth < 0:
                return i + 1
        elif depth == 0 and char == ';' and not enclosed:
            return i + 1
        elif depth == 0 and char == '.' and re.match(r'\.\s+[A-Z`(*"]', bullet[i:i + 3]):
            return i + 1
    return len(bullet)


def _clauses_from(marker, text):
    """For each place *marker* names a case in *text*: the text from it to the end of its clause
    (_clause_end), where its result is said."""
    marker = _flat(marker)
    found = []
    for bullet in _bullets(text):
        start = bullet.find(marker)
        while start >= 0:
            found.append(bullet[start:_clause_end(bullet, start)])
            start = bullet.find(marker, start + 1)
    return found


def _ids():
    return [case[0] for case in CASES]


@pytest.mark.parametrize('case, statements, old, now, markers', CASES, ids=_ids())
def test_case_result_now(case, statements, old, now, markers):
    """The table's current column is iam-012's answer."""
    assert _iam012(*statements) == now


@pytest.mark.parametrize('case, statements, old, now, markers', CASES, ids=_ids())
def test_notes_do_not_contradict_the_3130_result(case, statements, old, now, markers):
    """Bug: "no finding in 3.13.0" next to a case 3.13.0 reported CRITICAL, "(it was HIGH)" next to
    one it did not report."""
    section = _section_3131()
    for marker in markers:
        clauses = _clauses_from(marker, section)
        assert clauses, f'{marker!r} ({case}) is no longer in the 3.13.1 notes: update this table'
        for clause in clauses:
            if old:
                assert not _SAYS_NONE.search(clause), f'{case}: 3.13.0 said {old}, not "no finding": {clause}'
            else:
                assert not _SAYS_REPORTED.search(clause), f'{case}: 3.13.0 gave no finding: {clause}'


def test_clause_keeps_a_claim_with_its_case():
    text = ('- **x:** `A` was CRITICAL (no finding in 3.13.0). `B` is HIGH\n'
            '  (it was HIGH), and `A` (CRITICAL in 3.13.0); `B` stays.\n  - next `A` is new (no finding before)')
    assert _clauses_from('`A`', text) == ['`A` was CRITICAL (no finding in 3.13.0).',
                                          '`A` (CRITICAL in 3.13.0);', '`A` is new (no finding before)']
    assert _clauses_from('`B`', text) == ['`B` is HIGH (it was HIGH), and `A` (CRITICAL in 3.13.0);', '`B` stays.']
    first, second, third = _clauses_from('`A`', text)
    assert _SAYS_NONE.search(first) and not _SAYS_REPORTED.search(first)
    assert _SAYS_REPORTED.search(second) and _SAYS_NONE.search(third)
    assert _SAYS_REPORTED.search('stays CRITICAL, as in 3.13.0, which read no Deny')
    nested = '- (`C` + `D`: no finding; no finding in 3.13.0), then `C` (x; y). `C` ends; here'
    assert _clauses_from('`C`', nested) == ['`C` + `D`: no finding; no finding in 3.13.0)',
                                            '`C` (x; y).', '`C` ends;']
    assert _SAYS_NONE.search(_clauses_from('`C`', nested)[0])
    assert _sentences(text)[:2] == ['**x:** `A` was CRITICAL (no finding in 3.13.0).',
                                    '`B` is HIGH (it was HIGH), and `A` (CRITICAL in 3.13.0); `B` stays.']


# --------------------------------------------------------------------------
# The 3.13.0 column, on the v3.13.0 tag's own code (a git checkout with the tag only)
# --------------------------------------------------------------------------

_RUN_3130 = r'''
import importlib, json, sys
sys.path.insert(0, sys.argv[1])
check = importlib.import_module('kosty.providers.aws.services.iam.check_cross_account_no_external_id')
check.get_account_id = lambda session: sys.argv[2]


class Pages:
    def __init__(self, key, items):
        self.key, self.items = key, items

    def paginate(self, **kwargs):
        yield {self.key: self.items}


class Session:
    def __init__(self, roles):
        self.roles = roles

    def client(self, name, **kwargs):
        return self

    def get_paginator(self, name):
        return Pages('Roles' if name == 'list_roles' else 'Users', self.roles if name == 'list_roles' else [])


out = []
for statements in json.load(sys.stdin):
    role = {'RoleName': 'trust', 'RoleId': 'AROATRUSTROLE0000001', 'Arn': 'arn:aws:iam::%s:role/trust' % sys.argv[2],
            'AssumeRolePolicyDocument': {'Version': '2012-10-17', 'Statement': statements}}
    out.append([f.severity.value for f in check.check_cross_account_no_external_id(Session([role]), 'us-east-1')])
print(json.dumps(out))
'''


@pytest.fixture(scope='module')
def tree_3130(tmp_path_factory):
    git, tar = shutil.which('git'), shutil.which('tar')
    if not git or not tar or not os.path.exists(os.path.join(ROOT, '.git')):
        pytest.skip('not a git checkout, or no git / tar')
    if subprocess.run([git, '-C', ROOT, 'rev-parse', '-q', '--verify', 'refs/tags/v3.13.0'],
                      capture_output=True).returncode != 0:
        pytest.skip('no v3.13.0 tag in this checkout')
    target = tmp_path_factory.mktemp('v3130')
    archive = subprocess.run([git, '-C', ROOT, 'archive', '--format=tar', 'v3.13.0', 'kosty'], capture_output=True)
    if archive.returncode != 0 or not archive.stdout:     # the tag without its objects (a partial clone)
        pytest.skip('the v3.13.0 tree cannot be read: ' + archive.stderr.decode(errors='replace')[-200:])
    subprocess.run([tar, '-x', '-C', str(target)], input=archive.stdout, check=True)
    return str(target)


def test_old_column_is_what_3130_reported(tree_3130):
    """The 3.13.0 column is 3.13.0's own iam-012 (its code at the tag, run in a fresh interpreter)."""
    proc = subprocess.run([sys.executable, '-I', '-c', _RUN_3130, tree_3130, ACCOUNT_ID],
                          input=json.dumps([case[1] for case in CASES]), capture_output=True, text=True,
                          timeout=120)
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert dict(zip(_ids(), json.loads(proc.stdout))) == {case[0]: case[2] for case in CASES}


# --------------------------------------------------------------------------
# Other notes 3.13.0 contradicts
# --------------------------------------------------------------------------

def test_no_federated_reading_attributed_to_3130():
    """Bug: "as for the Federated principals in 3.13.0" (3.13.0 read no `Federated` principal)."""
    assert not re.search(r'Federated`? principals in 3\.13\.0', _flat(_section_3131()))


def test_save_to_notes_against_3130():
    """3.13.0 accepted every save_to path segment and wrote `save_to: "~/reports"` to
    `./~/reports/`: no note may say a segment "is accepted (it exited 2" or that `~/reports` "hung"."""
    notes = _sentences(_notes())
    assert not [s for s in notes if re.search(r'accepted \(it (?:exited|was refused)', s)]
    assert not [s for s in notes if '~/reports' in s and 'hung' in s]
    assert not [s for s in notes if 'U+0647 U+064E U+200D' in s]       # the line that said it exited 2


def test_no_new_critical_3130_already_gave():
    """Bug: the notes listed `Allow "*" sts:AssumeRoleWithWebIdentity` + `Deny "*" sts:AssumeRole`
    unless the organization as a new CRITICAL ("iam-012 reports (CRITICAL) `Principal "*"` allowed
    `sts:AssumeRoleWithWebIdentity` ... when a Deny of `sts:AssumeRole` only pins the caller"):
    3.13.0, which read no Deny, already reported it CRITICAL (table above)."""
    assert 'iam-012 reports (CRITICAL) `Principal "*"` allowed' not in _flat(_notes())


def test_save_to_exceptions_come_before_anything_else_is_refused():
    """Bug: the exceptions ended "a ZWJ / ZWNJ after a virama ... Anything else is refused", while
    a later note accepted a ZWJ after an Arabic letter and a prepended concatenation mark."""
    notes = _flat(_notes())
    head = notes.split('Anything else is refused', 1)
    assert len(head) == 2
    bullet = head[0].rsplit(' - ', 1)[1]
    for exception in ('after a virama', 'after an Arabic letter that joins', 'prepended concatenation mark',
                      'after an emoji', 'Mongolian'):
        assert exception in bullet, exception
    assert notes.count('Anything else is refused') == 1


def test_pricing_basis_was_never_printed_by_3130():
    """Bug: "per-service findings ... no longer print it": 3.13.0 printed no "Pricing basis" line."""
    for sentence in _sentences(_notes()):
        if 'Pricing basis' in sentence:
            assert 'no longer print' not in sentence, sentence


def test_snapshots_service_line():
    """Bug: "**Snapshots** — old, public": the Snapshots service has snapshots-001 (old snapshots)
    only; public EBS snapshots are ebs-005's."""
    from kosty.core.loader import PluginLoader
    from kosty.core.registry import registry
    from tests.conftest import _services_dir
    PluginLoader().load_directory(_services_dir())
    ids = sorted(c for c in registry.list_check_ids() if c.startswith('aws-snapshots-'))
    assert ids == ['aws-snapshots-001']
    assert registry.get_check('aws-ebs-005')['metadata'].description == 'Find public EBS snapshots'
    [line] = [l for l in _read('docs', 'DOCUMENTATION.md').splitlines() if l.startswith('13. **Snapshots**')]
    assert 'public' not in line.split('(', 1)[0] and 'old' in line
