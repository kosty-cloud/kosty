"""Compliance framework API — CIS AWS Foundations Benchmark v3.0.0 and AWS FSBP.

A thin, read-only layer over the generated data in ``_compliance_data`` (which
is produced and validated by ``scripts/generate_compliance_map.py``). It does
three things:

- resolve a user-typed framework name (``--framework cis``) to a canonical key;
- look up the controls a check maps to;
- populate ``CheckMetadata.compliance_ids`` on the registry so findings carry
  their control ids (the engine copies metadata.compliance_ids onto any finding
  that does not already set its own — see ``engine._run_check``).

No check logic changes: this is a metadata layer. Coverage is reported against
the controls kosty maps (``all_controls``), never the whole benchmark.
"""

from typing import Dict, List, Tuple

from kosty.core import _compliance_data as _data

#: Canonical framework keys, in display order.
FRAMEWORKS: Tuple[str, ...] = ('CIS', 'FSBP')

#: Accepted spellings on the command line -> canonical key.
_ALIASES = {
    'cis': 'CIS',
    'cis-aws': 'CIS',
    'cis-aws-foundations': 'CIS',
    'cis-3.0': 'CIS',
    'cis-3.0.0': 'CIS',
    'fsbp': 'FSBP',
    'aws-fsbp': 'FSBP',
    'aws-foundational-security-best-practices': 'FSBP',
    'foundational': 'FSBP',
}


def canonical_framework(name: str):
    """The canonical framework key for *name* (case/alias-insensitive), or None.

    Accepts the canonical keys themselves ('CIS', 'FSBP') and the aliases a user
    is likely to type ('cis', 'fsbp', 'cis-3.0', ...).
    """
    if not name:
        return None
    key = str(name).strip()
    if key in FRAMEWORKS:
        return key
    return _ALIASES.get(key.lower())


def controls_for(check_id: str, framework: str = None):
    """The controls *check_id* maps to.

    With *framework*, a tuple of control ids for that framework (empty if the
    check maps to no control there, or the framework is unknown). Without it,
    the whole ``{framework: (control id, ...)}`` mapping (empty dict if none).
    """
    entry = _data.COMPLIANCE_MAP.get(check_id, {})
    if framework is None:
        return dict(entry)
    canon = canonical_framework(framework)
    if canon is None:
        return ()
    return tuple(entry.get(canon, ()))


def control_title(framework: str, control_id: str) -> str:
    """The published title of *control_id* in *framework* (empty if unknown)."""
    canon = canonical_framework(framework)
    if canon is None:
        return ''
    return _data.CONTROLS.get(canon, {}).get(control_id, '')


def mapped_checks(framework: str) -> Dict[str, Tuple[str, ...]]:
    """``{check_id: (control id, ...)}`` for every check that maps to *framework*."""
    canon = canonical_framework(framework)
    if canon is None:
        return {}
    return {check_id: tuple(entry[canon])
            for check_id, entry in _data.COMPLIANCE_MAP.items()
            if canon in entry}


def all_controls(framework: str) -> Tuple[str, ...]:
    """Every control of *framework* that at least one check maps to — the honest
    coverage denominator. Sorted the way the catalogue is (CIS numerically)."""
    canon = canonical_framework(framework)
    if canon is None:
        return ()
    used = set()
    for entry in _data.COMPLIANCE_MAP.values():
        used.update(entry.get(canon, ()))
    catalogue_order = list(_data.CONTROLS.get(canon, {}))
    return tuple(c for c in catalogue_order if c in used)


def apply_to_registry(reg=None) -> int:
    """Populate ``metadata.compliance_ids`` from the mapping, for every mapped
    check currently registered. Idempotent, and non-destructive: a check that
    already declares its own compliance_ids keeps them. Returns the number of
    checks whose metadata was set. Safe to call after each ``load_plugins``.
    """
    if reg is None:
        from kosty.core.registry import registry as reg
    applied = 0
    for check_id, frameworks in _data.COMPLIANCE_MAP.items():
        check = reg.get_check(check_id)
        if check is None:
            continue
        metadata = check['metadata']
        if getattr(metadata, 'compliance_ids', None):
            continue  # a declared mapping wins
        # Fresh lists per check so findings never share a mutable mapping, and
        # the type matches Finding.compliance_ids (Dict[str, List[str]]).
        metadata.compliance_ids = {fw: list(ctrls) for fw, ctrls in frameworks.items()}
        applied += 1
    return applied


def coverage(findings, framework: str) -> Dict[str, Dict]:
    """Coverage of *framework* for a scan's *findings*.

    Returns ``{control_id: {'title': str, 'checks': [check_id, ...],
    'findings': int}}`` for every control kosty maps (the denominator), so a
    control nobody flagged this scan appears with ``findings == 0``. ``checks``
    is the set of kosty checks that map to the control, sorted.
    """
    canon = canonical_framework(framework)
    if canon is None:
        return {}
    checks_by_control: Dict[str, List[str]] = {}
    for check_id, controls in mapped_checks(canon).items():
        for ctrl in controls:
            checks_by_control.setdefault(ctrl, []).append(check_id)
    report: Dict[str, Dict] = {}
    for ctrl in all_controls(canon):
        report[ctrl] = {
            'title': _data.CONTROLS[canon].get(ctrl, ''),
            'checks': sorted(checks_by_control.get(ctrl, [])),
            'findings': 0,
        }
    for f in findings:
        ids = getattr(f, 'compliance_ids', None) or {}
        for ctrl in ids.get(canon, ()):  # only count controls in the denominator
            if ctrl in report:
                report[ctrl]['findings'] += 1
    return report
