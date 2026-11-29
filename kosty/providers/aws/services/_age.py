"""Resource age helpers for the cost checks (no check registered here).

An idle / unused verdict needs a whole observation window: a resource
launched an hour ago has an hour of near-zero metrics and was reported
"Idle (1% CPU over 7 days)" with savings. Checks skip resources created
inside their window.
"""

from datetime import datetime, timezone
from typing import Any, Optional


def as_datetime(value: Any) -> Optional[datetime]:
    """A timezone-aware datetime from a boto3 datetime, an ISO string or epoch seconds."""
    if value is None or value == '':
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=timezone.utc)
    try:
        parsed = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def created_after(value: Any, cutoff: datetime) -> bool:
    """True when the creation time is known and later than *cutoff* (too new to judge)."""
    created = as_datetime(value)
    return created is not None and created > cutoff
