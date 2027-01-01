"""Shared helpers for the IAM Access Analyzer checks.

IAM Access Analyzer is regional. An account can run several analyzers of
different types; only the *external access* analyzers (types ACCOUNT and
ORGANIZATION) detect resource policies that grant access to principals outside
the account's zone of trust. The UNUSED_ACCESS and INTERNAL_ACCESS analyzer
types serve other purposes and are not counted as external-access coverage.
"""

from typing import Any, Dict, List, Optional

# Analyzer `type` values that provide external-access analysis.
EXTERNAL_ACCESS_TYPES = ('ACCOUNT', 'ORGANIZATION')


def active_external_analyzers(analyzers: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Return the ACTIVE external-access analyzers among *analyzers*."""
    return [a for a in analyzers
            if a.get('type') in EXTERNAL_ACCESS_TYPES and a.get('status') == 'ACTIVE']


def first_active_external_analyzer_arn(analyzers: List[Dict[str, Any]]) -> Optional[str]:
    """ARN of the first ACTIVE external-access analyzer, or None if there is none."""
    active = active_external_analyzers(analyzers)
    return active[0]['arn'] if active else None
