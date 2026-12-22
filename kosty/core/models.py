"""Standardized data models for the Kosty scan engine.

These dataclasses define the contract between plugins and the core.
All checks must return Finding instances. The engine aggregates them
into ScanResult containers.

The Finding model is designed to be consumed by:
- The CLI reporter (console/JSON/CSV output)
- The web dashboard (JSON upload)
- The future kosty-compliance module (CIS/PCI/GDPR mapping)
"""

import math
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional, Tuple
from datetime import datetime, timezone
from enum import Enum


class Severity(str, Enum):
    """Severity levels for audit findings, ordered from most to least critical."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingType(str, Enum):
    """Whether a finding represents wasted spend or a security risk."""
    COST = "cost"
    SECURITY = "security"


# Severity values ordered most to least critical (the Severity enum's own order).
# Single source of truth for "at or above" comparisons such as `--fail-on`.
SEVERITY_ORDER: Tuple[str, ...] = tuple(s.value for s in Severity)


@dataclass
class Finding:
    """A single audit finding produced by a check.

    Required fields: check_id, service, resource_id, region, account_id,
                     issue, severity, finding_type

    Compliance-ready: compliance_ids maps framework → control IDs.
    Example: {"CIS": ["1.4", "1.5"], "PCI": ["8.3.1"]}
    """

    check_id: str
    service: str
    resource_id: str
    region: str
    account_id: str
    issue: str
    severity: Severity
    finding_type: FindingType
    risk: str = ""
    resource_name: str = ""
    arn: str = ""
    details: Dict[str, Any] = field(default_factory=dict)
    monthly_savings: float = 0.0
    compliance_ids: Dict[str, List[str]] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize to the standard output format.

        Produces a flat dict compatible with:
        - Legacy dashboard (Service, Issue, severity, type, Region, ResourceId)
        - CLI reporter
        - Future compliance module (check_id, compliance_ids)
        """
        # Both casings kept for backward compat with the legacy reporter
        # and the dashboard, which uses mixed-case field names.
        d = {
            'AccountId': self.account_id,
            'Region': self.region,
            'region': self.region,
            'Service': self.service,
            'service': self.service,
            'ResourceId': self.resource_id,
            'resource_id': self.resource_id,
            'ResourceName': self.resource_name or self.resource_id,
            'resource_name': self.resource_name or self.resource_id,
            'ARN': self.arn,
            'Issue': self.issue,
            'type': self.finding_type.value,
            'severity': self.severity.value,
            'Risk': self.risk,
            'check': self.check_id,
            'monthly_savings': self.monthly_savings,
        }
        # details is a free-form dict plugins use for resource-specific context
        # (e.g. instance_type, avg_cpu). Flattened here so consumers don't need
        # to know about the nesting.
        if self.details:
            d.update(self.details)
        # Include compliance mapping if present
        if self.compliance_ids:
            d['compliance_ids'] = self.compliance_ids
        return d


@dataclass
class CheckMetadata:
    """Metadata describing a registered check."""

    check_id: str
    service: str
    provider: str
    finding_type: FindingType
    description: str = ""
    requires_deep: bool = False
    compliance_ids: Dict[str, List[str]] = field(default_factory=dict)
    region_scope: str = 'regional'  # 'regional' | 'global' — global checks run once per scan


# What every monthly_savings figure is: the checks price a resource at its us-east-1
# On-Demand list price (services/_pricing.py and the figures written in the checks),
# whatever its region; prices vary by region (an ALB is $0.0225/h in us-east-1,
# $0.034/h in sa-east-1) and China regions bill in CNY. Printed on the console where
# a dollar estimate is shown (a total, a finding's savings or its risk text naming the
# amount: cli.utils.shows_an_estimate) and written in every JSON report
# ("pricing_basis"); the figures are not converted.
PRICING_BASIS = ("estimates at us-east-1 On-Demand list prices, in USD; other regions are"
                 " priced differently, and China regions bill in CNY")
PRICING_BASIS_LINE = f"Pricing basis: {PRICING_BASIS}"


def plain_sum(values) -> float:
    """The savings *values* added one after the other, left to right, as the dashboard adds
    them (dashboard/index.html, Array.reduce). sum() of floats is compensated since Python
    3.12: 0.001 + 0.092 + 0.302 rounded to $0.39 on Python 3.13 and to $0.40 on 3.10 and on
    the dashboard. Every savings total kosty computes goes through here (lot 174)."""
    total = 0
    for value in values:
        total += value
    return total


def deduplicated_savings(keyed_savings) -> float:
    """Sum savings keeping only the largest value per key.

    *keyed_savings* is an iterable of ``(key, savings)``; findings without a
    resource id should pass a unique key so they are not merged.
    """
    best = {}
    for key, savings in keyed_savings:
        savings = savings or 0
        if savings > best.get(key, 0):
            best[key] = savings
    return round(plain_sum(best.values()), 2)


# Whole cents of a headline from this many on are not all floats apart (2**53 is the first
# integer a float skips past; 2**52 leaves room for the rows' floors), nor added exactly
# by the dashboard: about $45 trillion a month.
EXACT_CENTS = 2 ** 52


def attributed_cents(amounts, total: float) -> Optional[List[int]]:
    """Whole cents of each exact amount of *amounts* (a list, in order) adding up exactly to
    *total*, the headline (deduplicated_savings: already rounded to cents).

    Largest remainder: each amount gets its cents rounded down, then the cents left go one
    each to the largest fractions of a cent (the earlier on a tie); were the floors above the
    total, the smallest fractions give one back. Each amount rounded to cents on its own made
    the rows add up to a cent more or less than the headline (four findings of $3.796 in three
    rows: $7.59 + $3.80 + $3.80 = $15.19 under a headline of $15.18). The dashboard
    (dashboard/index.html, attributedCents) does the same, operation for operation.

    None when the figures are beyond exact cents (a headline of EXACT_CENTS cents or more,
    infinite or not a number, or the amounts' floors adding up, row after row, to as much):
    the caller rounds each amount alone, as 3.13.0 did. The cents
    left were handed out one pass of len(amounts) cents at a time: a headline of ~1e25 $/month
    left ~1e16 cents, an endless loop. The passes are now counted (divmod), not run.
    """
    if not total * 100 < EXACT_CENTS:   # inf and NaN too
        return None
    # 7.59 * 100 is 758.9999999999999: 758 cents and a fraction of .99..., the largest, so its
    # cent comes back first
    floors = [math.floor(amount * 100) for amount in amounts]
    order = sorted(range(len(floors)), key=lambda i: (-(amounts[i] * 100 - floors[i]), i))
    floored = 0
    for floor in floors:
        floored += floor
        # the rows' cents beyond exact cents too (a total far below its amounts): the dashboard's
        # float sum stays exact, and decides as here, while every partial sum is under the bound
        if not -EXACT_CENTS < floored < EXACT_CENTS:
            return None
    left = round(total * 100) - floored
    if left > 0 and order:
        # every amount gets one cent per full pass, the first `rest` in order one more
        passes, rest = divmod(left, len(order))
        for k, i in enumerate(order):
            floors[i] += passes + (k < rest)
        left = 0
    for i in reversed(order):
        if left >= 0:
            break
        if floors[i] > 0:
            floors[i] -= 1
            left += 1
    return floors


def savings_entries(item: Any):
    """(key, savings) pairs of one finding, keyed by the physical resource priced.

    *item* is a Finding or its to_dict() form. A finding whose saving is the
    cost of other resources (ec2-001: the volumes of a stopped instance) lists
    them in details['priced_volumes'] {volume_id: monthly cost}; those keys are
    the volumes themselves, so ebs-002 on the same volume is not added on top.
    """
    if isinstance(item, Finding):
        account, region, service = item.account_id, item.region, item.service
        resource, savings, details = item.resource_id, item.monthly_savings, item.details or {}
    else:
        account, region, service = item.get('AccountId'), item.get('Region'), item.get('Service', '')
        resource, savings, details = item.get('ResourceId'), item.get('monthly_savings'), item
    volumes = details.get('priced_volumes') if isinstance(details, dict) else None
    if isinstance(volumes, dict) and volumes:
        for volume_id, cost in volumes.items():
            yield (account, region, 'ebs', volume_id), cost or 0
        return
    # a Multi-AZ DB cluster finding prices its member instances (rds-001 and
    # rds-002 on one cluster, or an instance named like a cluster, counted once)
    instances = details.get('priced_instances') if isinstance(details, dict) else None
    if isinstance(instances, dict) and instances:
        for instance_id, cost in instances.items():
            yield (account, region, 'rds', instance_id), cost or 0
        return
    yield (account, region, str(service or '').lower(), resource or id(item)), savings or 0


def total_savings_of(items) -> float:
    """Monthly savings of findings (or dicts) with each physical resource counted once."""
    return deduplicated_savings(entry for item in items for entry in savings_entries(item))


@dataclass
class ScanResult:
    """Aggregated results from a scan run."""

    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    findings: List[Finding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    @property
    def total_issues(self) -> int:
        """Total number of findings across all services."""
        return len(self.findings)

    @property
    def total_savings(self) -> float:
        """Monthly savings across all findings, each resource counted once.

        Several checks can price the same resource (an idle instance is also
        oversized; an LB with no targets is also underutilised). Summing them
        reported more than 100% of the resource's cost, so the largest saving
        per (account, region, service, resource) is kept.
        """
        return total_savings_of(self.findings)

    @property
    def security_findings(self) -> List[Finding]:
        """All findings with finding_type == SECURITY."""
        return [f for f in self.findings if f.finding_type == FindingType.SECURITY]

    @property
    def cost_findings(self) -> List[Finding]:
        """All findings with finding_type == COST."""
        return [f for f in self.findings if f.finding_type == FindingType.COST]

    def findings_by_service(self) -> Dict[str, List[Finding]]:
        """Group findings by service name."""
        grouped: Dict[str, List[Finding]] = {}
        for f in self.findings:
            grouped.setdefault(f.service, []).append(f)
        return grouped

    def findings_by_compliance(self, framework: str) -> Dict[str, List[Finding]]:
        """Group findings by compliance control ID for a given framework.

        Args:
            framework: Compliance framework name (e.g., "CIS", "PCI").

        Returns:
            Dict mapping control_id to list of findings.
        """
        grouped: Dict[str, List[Finding]] = {}
        for f in self.findings:
            for control_id in f.compliance_ids.get(framework, []):
                grouped.setdefault(control_id, []).append(f)
        return grouped

    def to_dict(self) -> Dict[str, Any]:
        """Serialize to a JSON-safe dict for programmatic consumers."""
        return {
            'scan_timestamp': self.timestamp.isoformat(),
            'total_issues': self.total_issues,
            'total_monthly_savings': self.total_savings,
            'findings': [f.to_dict() for f in self.findings],
            'errors': self.errors,
        }
