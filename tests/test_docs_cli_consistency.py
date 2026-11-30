"""Anti-drift test: every `kosty ...` command shown in the docs must exist.

Bug: CLI_REFERENCE.md, EXAMPLES.md, CONFIGURATION.md, MULTI_PROFILE_GUIDE.md,
DOCUMENTATION.md, README.md and install.sh showed dozens of commands and
options that do not exist (e.g. `kosty s3 check-public-read-access`,
`kosty rds ... --cpu-threshold`, `kosty audit --config-file X`). Users copying
them got "No such command/option".

The test extracts each invocation from code blocks and inline code, walks
the real click command tree (kosty.cli.cli) and checks that every
subcommand and option exists where it is used and that choice values (e.g.
--output) are valid. It never runs a scan.
"""

import os
import re
import shlex

import click
import pytest

from kosty.cli import cli

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
DOC_FILES = ['README.md', 'install.sh'] + [
    os.path.join('docs', name) for name in sorted(os.listdir(os.path.join(ROOT, 'docs')))
    if name.endswith('.md') and name != 'RELEASE_NOTES.md'   # release notes describe history
]

_INLINE = re.compile(r'`(kosty [^`]+)`')
_STOP_TOKENS = {'|', '>', '>>', '&&', '||', ';', '2>&1', '&'}


def _invocations(path):
    """Yield (line_no, command) for each `kosty ...` invocation in a file."""
    with open(os.path.join(ROOT, path), encoding='utf-8') as fh:
        lines = fh.read().splitlines()
    in_block = path.endswith('.sh')
    pending = ''
    for no, line in enumerate(lines, 1):
        if pending:
            line = pending + ' ' + line.strip()
            pending = ''
        if in_block and line.rstrip().endswith(' \\'):  # shell continuation (not a Windows path)
            pending = line.rstrip()[:-1]
            continue
        stripped = line.strip()
        if stripped.startswith('```'):
            in_block = not in_block
            continue
        candidates = []
        if in_block:
            text = re.sub(r'^\s*(\$\s+|echo\s+["\']?\s*)', '', line).strip().strip('"\'')
            if text.startswith('kosty ') or text == 'kosty':
                candidates.append(text)
        candidates += _INLINE.findall(line)
        for cmd in candidates:
            yield no, cmd


def _tokens(command):
    command = command.split(' #', 1)[0]
    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = command.split()
    out = []
    for tok in tokens[1:]:
        if tok in _STOP_TOKENS or tok.startswith(('>', '2>', '1>')):
            break
        out.append(tok)
    return out


def _is_placeholder(token):
    return (token.startswith(('<', '[', '{', '$')) or token in ('...', '…')
            or token.upper() == token and token.isalpha() and len(token) > 1)


def _option(command, name):
    for param in command.params:
        if isinstance(param, click.Option) and name in param.opts + param.secondary_opts:
            return param
    return None


def _check(command_text):
    """Return an error string, or None when the invocation is valid."""
    tokens = _tokens(command_text)
    node = cli
    path = ['kosty']
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if _is_placeholder(tok):
            return None  # e.g. `kosty <service> [OPTIONS]`: a pattern, not a command
        if tok.startswith('-'):
            name, _, inline_value = tok.partition('=')
            if name in ('--help', '-h'):
                return None
            opt = _option(node, name)
            if opt is None:
                return f"{' '.join(path)}: no such option {name}"
            takes_value = not (opt.is_flag or opt.count)
            if takes_value and not inline_value:
                i += 1
                if i >= len(tokens):
                    return f"{' '.join(path)}: option {name} needs a value"
                inline_value = tokens[i]
            if (takes_value and isinstance(opt.type, click.Choice) and not _is_placeholder(inline_value)
                    and inline_value not in opt.type.choices):
                return f"{' '.join(path)}: invalid value {inline_value!r} for {name} (choose from {', '.join(opt.type.choices)})"
            i += 1
            continue
        if isinstance(node, click.Group):
            sub = node.commands.get(tok)
            if sub is None:
                return f"{' '.join(path)}: no such command {tok!r}"
            node = sub
            path.append(tok)
            i += 1
            continue
        return f"{' '.join(path)}: unexpected argument {tok!r}"
    return None


def _all_invocations():
    for path in DOC_FILES:
        for no, cmd in _invocations(path):
            yield path, no, cmd


def test_documented_commands_exist():
    problems = []
    for path, no, cmd in _all_invocations():
        error = _check(cmd)
        if error:
            problems.append(f"{path}:{no}: `{cmd}` -> {error}")
    assert not problems, "Documented commands that do not work:\n" + "\n".join(problems)


def test_the_extractor_finds_commands():
    """Guard: the test must actually see the docs' commands."""
    assert sum(1 for _ in _all_invocations()) > 100


@pytest.mark.parametrize("cmd,ok", [
    ("kosty ec2 audit --region eu-west-3", True),
    ("kosty --config-file k.yaml audit --profile prod", True),
    ("kosty audit --config-file k.yaml", False),
    ("kosty s3 check-public-read-access", False),
    ("kosty ec2 audit --output all", True),   # accepted by every command since 3.11.0
    ("kosty <service> [OPTIONS]", True),
])
def test_checker_itself(cmd, ok):
    assert (_check(cmd) is None) is ok


def test_generated_cli_reference_is_up_to_date():
    """The service-command section of CLI_REFERENCE.md is generated from the CLI;
    run `python scripts/generate_cli_reference.py` after changing a command."""
    import subprocess
    import sys
    result = subprocess.run([sys.executable, os.path.join(ROOT, 'scripts', 'generate_cli_reference.py'), '--check'],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
