"""Bucket region lookups shared by the S3 checks (no check registered here).

Twelve checks asked GetBucketLocation for the same buckets (one call per
bucket per check). The answer is now cached per account and bucket for the
whole scan: one call per bucket.

ListBuckets returns ``BucketRegion`` only when the request has a parameter
(MaxBuckets, Prefix ...), which the checks do not send today; a bucket that
carries it needs no call at all.
"""

import threading
from typing import Any, Dict, Tuple

from kosty.providers.aws.session_utils import _session_key

_CACHE: Dict[Tuple[str, str], Dict[str, Any]] = {}
_LOCK = threading.Lock()


def bucket_location(session: Any, s3: Any, bucket: Any) -> Dict[str, Any]:
    """Same shape as GetBucketLocation: {'LocationConstraint': region-or-None}."""
    name = bucket['Name'] if isinstance(bucket, dict) else bucket
    if isinstance(bucket, dict) and bucket.get('BucketRegion'):
        region = bucket['BucketRegion']
        return {'LocationConstraint': None if region == 'us-east-1' else region}
    key = _session_key(session)
    if key is not None:
        with _LOCK:
            cached = _CACHE.get((key, name))
        if cached is not None:
            return cached
    location = s3.get_bucket_location(Bucket=name)
    constraint = location.get('LocationConstraint')
    # Buckets created long ago in Ireland answer the legacy "EU".
    answer = {'LocationConstraint': 'eu-west-1' if constraint == 'EU' else constraint}
    if key is not None:
        with _LOCK:
            _CACHE[(key, name)] = answer
    return answer


def clear_cache() -> None:
    with _LOCK:
        _CACHE.clear()
