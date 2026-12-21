"""Regression tests for lot 169 (3.13.1, audit 43, docs / tests):

1. (T2) The iam-018 pattern count is written in its check description, README.md (three
   times), DOCUMENTATION.md and SERVICES.md: each "(N patterns)" / "N known escalation
   patterns" is now compared with len(ESCALATION_PATTERNS), N taken from the code.
2. (D2) CONFIGURATION.md named only `~/.kosty` or the directory of `--config-file` as the
   directory whose missing `x` permission is a configuration error: HOME and the ancestors of
   `--config-file` are too, and the message names the directory (lot 169, M2 / L1).
3. (D3) ARCHITECTURE_V3.md said "IAM and S3 checks have region_scope='global'": aws-iam-016 is
   regional.
"""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COUNT = re.compile(r'(\d+) (?:known )?(?:escalation )?patterns')


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def _escalation_counts(text):
    """The "N patterns" numbers of the lines that speak of privilege escalation."""
    return [int(m.group(1)) for line in text.splitlines() if 'scalation' in line for m in COUNT.finditer(line)]


def test_pattern_count_everywhere_is_the_codes():
    from kosty.providers.aws.services.iam import check_privilege_escalation as module
    count = len(module.ESCALATION_PATTERNS)
    source = _read('kosty', 'providers', 'aws', 'services', 'iam', 'check_privilege_escalation.py')
    [registered] = re.findall(r'check_id="aws-iam-018".*?description="([^"]*)"', source)
    assert registered == f"Detect privilege escalation paths ({count} patterns)"
    expected = {('README.md',): 3, ('docs', 'DOCUMENTATION.md'): 1, ('docs', 'SERVICES.md'): 1}
    for parts, mentions in expected.items():
        assert _escalation_counts(_read(*parts)) == [count] * mentions, parts


def test_count_reader_sees_every_form():
    """The forms used: "(25 patterns)", "25 known escalation patterns"; other numbers ignored."""
    assert _escalation_counts('privilege escalation (25 patterns)\n25 known escalation patterns with\n'
                              'escalation detects 3 known patterns\nother 7 patterns') == [25, 25, 3]


def test_configuration_names_every_unsearchable_directory():
    text = ' '.join(_read('docs', 'CONFIGURATION.md').split())
    assert '`~/.kosty` or the directory of `--config-file` without `x` permission' not in text
    assert ('A directory on the way to `~/.kosty/config.yaml` or to `--config-file` without `x` (search) '
            'permission — `~/.kosty`, the home directory itself, the directory of `--config-file` or one of '
            'its ancestors — is a configuration error (exit 1, "cannot tell whether it exists", naming that '
            'directory)') in text
    assert 'a symbolic link kosty cannot follow' in text


def test_architecture_global_scope_sentence():
    text = _read('docs', 'ARCHITECTURE_V3.md')
    assert "IAM and S3 checks have `region_scope='global'`" not in text
    assert ("the IAM and S3 checks (except `aws-iam-016`, regional: it lists each region's Lambda functions) "
            "have `region_scope='global'`") in ' '.join(text.split())
    services = _read('docs', 'SERVICES.md')
    regional = sorted(m.group(1) for m in re.finditer(r'^\| `(aws-(?:iam|s3)-\d+)` \|[^|]*\|[^|]*\| regional \|',
                                                      services, re.M))
    assert regional == ['aws-iam-016']   # the catalogue is generated from the registry
