"""Regression tests of lot 145 (audit 35, release notes).

The 3.13.1 header said "No check ID or option change" while `--deep` was added to three
`kosty lambda` commands; the upgrade notes missed `save_to: ~/…` (now the home directory, so
refused outside the current directory, exit 1), RDS checks skipping Neptune / DocumentDB,
eip-001 skipping service-managed addresses, bedrock-003's new finding and iam-012's
`Principal "*"` pinned to another account (rows in test_regress_lot137_docs.CHANGES).
"""
import os
import re

import click

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _options():
    from kosty.cli import cli
    found = {}

    def walk(cmd, path):
        found[' '.join(path) or 'kosty'] = sorted(
            o for p in cmd.params for o in list(getattr(p, 'opts', [])) + list(getattr(p, 'secondary_opts', []))
            if o.startswith('-'))
        if isinstance(cmd, click.Group):
            for name, sub in sorted(cmd.commands.items()):
                walk(sub, path + [name])
    walk(cli, [])
    return found


# "`--deep` on `kosty lambda audit`, `security-audit` and `check-public`": an option, then
# the commands that gained it, the first one in full, the next ones by their last word
# (commands of the same group).
_NAMED = re.compile(r"`(--[\w-]+)` on ((?:`[^`]+`)(?:(?:, | and )`[^`]+`)*)")


def _named_in_header(header):
    """{option: set of commands the header says gained it}."""
    named = {}
    for option, commands in _NAMED.findall(header):
        items = re.findall(r"`([^`]+)`", commands)
        first = items[0].split()
        assert first[0] == 'kosty' and len(first) >= 2, items
        group = first[1:-1]
        named.setdefault(option, set()).update(
            [' '.join(first[1:])] + [' '.join(group + [leaf]) for leaf in items[1:]])
    return named


def _header():
    with open(os.path.join(ROOT, 'docs', 'RELEASE_NOTES.md'), encoding='utf-8') as fh:
        section = fh.read().split('\n## Version 3.13.1 ', 1)[1]
    return ' '.join(section.split('\n### ', 1)[0].split())


def test_every_option_added_since_3130_is_named_in_the_header():
    """The options of 3.13.0 are frozen in tests/cli_options_3130.py (every command of
    the click tree, generated from the v3.13.0 tag): an option added since must be named in
    the 3.13.1 header, with the commands that gained it."""
    from tests.cli_options_3130 import OPTIONS_3130 as frozen
    now = _options()
    assert set(frozen) <= set(now), sorted(set(frozen) - set(now))      # no command removed
    header = _header()
    added = {(cmd, opt) for cmd, opts in now.items() for opt in set(opts) - set(frozen.get(cmd, []))}
    removed = {(cmd, opt) for cmd, opts in frozen.items() for opt in set(opts) - set(now.get(cmd, []))}
    assert not removed, sorted(removed)
    assert 'No check ID or option change' not in header or not added, sorted(added)
    gained = {}
    for cmd, opt in added:
        gained.setdefault(opt, set()).add(cmd)
    assert gained == _named_in_header(header)   # exactly the commands that gained each option


def test_header_parser_is_exact():
    named = _named_in_header('one new option: `--deep` on `kosty lambda audit`, `security-audit` and '
                             '`check-public` (x).')
    assert named == {'--deep': {'lambda audit', 'lambda security-audit', 'lambda check-public'}}
    assert _named_in_header('`--x` on `kosty audit`') == {'--x': {'audit'}}
    # an option added to another command than the ones named is a mismatch
    assert named != {'--deep': {'lambda audit', 'lambda security-audit', 'lambda check-public',
                                's3 security-audit'}}

def test_header_names_the_lambda_deep_option():
    header = _header()
    assert 'No check ID or option change' not in header
    assert '`--deep` on `kosty lambda audit`, `security-audit` and `check-public`' in header
