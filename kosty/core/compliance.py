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

#: Human-readable framework names for report headings.
FRAMEWORK_LABELS = {
    'CIS': f'CIS AWS Foundations Benchmark v{_data.CIS_VERSION}',
    'FSBP': 'AWS Foundational Security Best Practices',
}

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
        # Fresh dict + lists so this metadata is independent of the module-level
        # mapping, and its type matches Finding.compliance_ids (Dict[str,List[str]]).
        # The engine copies again onto each finding (engine._run_check), so findings
        # never alias this per-check mapping either.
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
        ids = _compliance_ids_of(f)
        for ctrl in ids.get(canon, ()):  # only count controls in the denominator
            if ctrl in report:
                report[ctrl]['findings'] += 1
    return report


def _compliance_ids_of(finding) -> Dict[str, List[str]]:
    """The compliance_ids of a finding, whether it is a Finding object or a
    serialised finding dict (reporter output carries dicts). Empty when absent."""
    if isinstance(finding, dict):
        return finding.get('compliance_ids') or {}
    return getattr(finding, 'compliance_ids', None) or {}


def coverage_report_lines(findings, framework: str, verbose: bool = False) -> List[str]:
    """Human-readable coverage summary lines for *framework* over *findings*.

    The denominator is the controls kosty maps (see ``coverage``); the heading
    says so, so the figure is never mistaken for whole-benchmark coverage.
    Flagged controls are listed with their finding count; clean ones are
    summarised as a count unless *verbose*. Returns [] for an unknown framework.
    """
    canon = canonical_framework(framework)
    if canon is None:
        return []
    cov = coverage(findings, canon)
    flagged = [(c, v) for c, v in cov.items() if v['findings']]
    clean = [c for c, v in cov.items() if not v['findings']]
    width = max((len(c) for c in cov), default=0)
    label = FRAMEWORK_LABELS[canon]
    lines = [
        f"🧭 {label} — coverage of the {len(cov)} control(s) kosty maps",
        f"   {len(flagged)} with findings, {len(clean)} clean in this scan",
    ]
    for ctrl, v in flagged:
        lines.append(f"   ✗ {ctrl:<{width}}  {v['title']}  ({v['findings']})")
    if verbose:
        for ctrl in clean:
            lines.append(f"   ✓ {ctrl:<{width}}  {cov[ctrl]['title']}")
    return lines


#: The per-control matrix statuses, worst-first (display order).
MATRIX_STATUSES: Tuple[str, ...] = ('non_compliant', 'compliant', 'not_covered')

#: Frameworks whose matrix denominator is the full catalogue, so a control no
#: check maps shows as ``not_covered``. Others use the mapped subset (no
#: not_covered axis). CIS carries the full AWS Security Hub v3.0.0 crosswalk.
_WHOLE_CATALOGUE_FRAMEWORKS = frozenset({'CIS'})


def compliance_matrix(findings, framework: str) -> Dict[str, Dict]:
    """Per-control status matrix for *framework* over a scan's *findings*.

    Returns an ordered ``{control_id: {...}}`` in catalogue order (CIS numeric).
    For CIS the denominator is the full AWS Security Hub v3.0.0 crosswalk
    catalogue, so a control no kosty check maps appears with status
    ``'not_covered'``; for FSBP the denominator is the controls kosty maps, so
    no control is ``not_covered``. Each value carries:

    - ``title``: the published control title;
    - ``checks``: the kosty checks mapping to it, sorted (``[]`` if none);
    - ``findings``: how many of this scan's findings reference it;
    - ``status``: ``'not_covered'`` (no check maps it), ``'non_compliant'``
      (mapped and flagged this scan) or ``'compliant'`` (mapped, zero findings).

    Empty dict for an unknown framework.
    """
    canon = canonical_framework(framework)
    if canon is None:
        return {}
    checks_by_control: Dict[str, List[str]] = {}
    for check_id, controls in mapped_checks(canon).items():
        for ctrl in controls:
            checks_by_control.setdefault(ctrl, []).append(check_id)
    if canon in _WHOLE_CATALOGUE_FRAMEWORKS:
        catalogue = list(_data.CONTROLS.get(canon, {}))
    else:
        catalogue = list(all_controls(canon))
    counts: Dict[str, int] = {}
    for f in findings:
        ids = _compliance_ids_of(f)
        for ctrl in ids.get(canon, ()):
            counts[ctrl] = counts.get(ctrl, 0) + 1
    matrix: Dict[str, Dict] = {}
    for ctrl in catalogue:
        checks = sorted(checks_by_control.get(ctrl, []))
        n = counts.get(ctrl, 0) if checks else 0
        if not checks:
            status = 'not_covered'
        elif n:
            status = 'non_compliant'
        else:
            status = 'compliant'
        matrix[ctrl] = {
            'title': _data.CONTROLS[canon].get(ctrl, ''),
            'checks': checks,
            'findings': n,
            'status': status,
        }
    return matrix


def matrix_summary(matrix: Dict[str, Dict]) -> Dict[str, int]:
    """Counts per status for a :func:`compliance_matrix` result, plus ``total``."""
    summary = {'total': len(matrix), 'non_compliant': 0, 'compliant': 0, 'not_covered': 0}
    for value in matrix.values():
        summary[value['status']] = summary.get(value['status'], 0) + 1
    return summary
