"""Baseline / suppression file for `kosty audit` (3.14, axe A).

A baseline records the findings a team has already seen and accepted. On a later
run, `--baseline <file>` suppresses every finding already in it, so only *new*
findings surface — the usual CI pattern (tfsec, checkov): fail the build on what
changed, not on the backlog.

A finding's identity is ``(check, account, region, resource)`` — the same four
fields that identify a SARIF result — where *resource* is the ARN when the finding
has one (as `exclude.arns` matches), else the resource id. Two findings of
different checks on one resource stay distinct (unlike `exclude.arns`, which
silences a resource wholesale). The identity is hashed to a stable fingerprint so
the file does not grow unwieldy and a resource name is not pinned in clear text.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, Iterable, FrozenSet, List, Tuple

BASELINE_VERSION = 1


class BaselineError(Exception):
    """A baseline file could not be read or is malformed."""


def finding_fingerprint(check: str, account: str, region: str, resource: str) -> str:
    """Stable SHA-256 of a finding's identity (NUL-joined so fields cannot run together)."""
    return hashlib.sha256('\0'.join((check, account, region, resource)).encode('utf-8')).hexdigest()


def identity_of(item: Dict[str, Any]) -> Tuple[str, str, str, str]:
    """(check, account, region, resource) of a finding dict (``Finding.to_dict()`` shape).

    *resource* prefers the ARN (what `exclude.arns` matches), then the resource id.
    Both key casings are accepted, as elsewhere in the output layer.
    """
    check = str(item.get('check') or '')
    account = str(item.get('AccountId') or item.get('account_id') or '')
    region = str(item.get('Region') or item.get('region') or '')
    resource = str(item.get('ARN') or item.get('resource_id') or item.get('ResourceId') or '')
    return check, account, region, resource


def fingerprint_of(item: Dict[str, Any]) -> str:
    """Fingerprint of a finding dict."""
    return finding_fingerprint(*identity_of(item))


def load_baseline(path: str) -> FrozenSet[str]:
    """Read a baseline file and return the set of finding fingerprints it records.

    Raises BaselineError with a clear message when the file is missing, is not
    JSON, or does not have the expected shape. An entry without a stored
    ``fingerprint`` is recomputed from its ``check``/``account``/``region``/
    ``resource`` fields, so a hand-written baseline still works.
    """
    try:
        with open(path, encoding='utf-8') as fh:
            data = json.load(fh)
    except FileNotFoundError:
        raise BaselineError(f"baseline file not found: {path}") from None
    except (OSError, UnicodeDecodeError) as exc:
        raise BaselineError(f"baseline file could not be read: {path}: {exc}") from None
    except json.JSONDecodeError as exc:
        raise BaselineError(f"baseline file is not valid JSON: {path}: {exc}") from None

    if not isinstance(data, dict) or not isinstance(data.get('findings'), list):
        raise BaselineError(f"baseline file has no 'findings' list: {path}")

    fingerprints = set()
    for entry in data['findings']:
        if not isinstance(entry, dict):
            raise BaselineError(f"baseline file has a malformed finding entry: {path}")
        fingerprint = entry.get('fingerprint')
        if not fingerprint:
            fingerprint = finding_fingerprint(
                str(entry.get('check') or ''), str(entry.get('account') or ''),
                str(entry.get('region') or ''), str(entry.get('resource') or ''))
        fingerprints.add(str(fingerprint))
    return frozenset(fingerprints)


def build_baseline(findings: Iterable[Dict[str, Any]], kosty_version: str, timestamp) -> str:
    """Serialise finding dicts as a baseline document (JSON text).

    Each entry keeps the identity fields in clear (for a human reading the file)
    alongside the fingerprint matching uses. Entries are sorted and de-duplicated
    so the file is stable across runs (no spurious diff when nothing changed).
    """
    entries: Dict[str, Dict[str, str]] = {}
    for item in findings:
        if not isinstance(item, dict):
            continue
        check, account, region, resource = identity_of(item)
        fingerprint = finding_fingerprint(check, account, region, resource)
        entries[fingerprint] = {
            'fingerprint': fingerprint,
            'check': check, 'account': account, 'region': region, 'resource': resource,
        }
    ordered: List[Dict[str, str]] = [entries[k] for k in sorted(entries)]
    document = {
        'baseline_version': BASELINE_VERSION,
        'generated': timestamp.isoformat(),
        'kosty_version': str(kosty_version),
        'finding_count': len(ordered),
        'findings': ordered,
    }
    return json.dumps(document, indent=2, ensure_ascii=False) + '\n'
