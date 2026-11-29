"""One IAM inventory per account, shared by the IAM checks (no check registered here).

iam-018 (privilege escalation), iam-008, iam-009, iam-013, iam-014/015 and
bedrock-004 each walked every user, group and role and fetched every inline
and managed policy separately: thousands of calls per account (GetPolicy +
GetPolicyVersion per attachment, GetGroupPolicy per group per user ...), and
iam-018 alone set the critical path of a full audit.

``GetAccountAuthorizationDetails`` returns users, groups, roles, their inline
policies, attachments and every customer-managed policy with its versions in a
handful of pages. The snapshot is fetched once per account (credentials) and
reused by every check for a few minutes.

If the call is not allowed or fails, ``snapshot()`` returns None and the
checks fall back to their per-resource calls.
"""

import threading
import time
from typing import Any, Dict, List, Optional

from kosty.providers.aws.error_utils import is_permission_error, record_check_error
from kosty.providers.aws.session_utils import _session_key

_TTL_SECONDS = 600
_CACHE: Dict[str, tuple] = {}
_LOCK = threading.Lock()
_KEY_LOCKS: Dict[str, threading.Lock] = {}

# AWS-managed policy documents (arn:<partition>:iam::aws:policy/...): the same
# in every account, so one read serves the whole scan, organization included.
_AWS_MANAGED: Dict[str, tuple] = {}
_AWS_MANAGED_LOCKS: Dict[str, threading.Lock] = {}


class AuthzSnapshot:
    """Parsed GetAccountAuthorizationDetails result."""

    def __init__(self, pages: List[Dict[str, Any]]):
        self.users: List[Dict[str, Any]] = []
        self.groups: Dict[str, Dict[str, Any]] = {}
        self.roles: List[Dict[str, Any]] = []
        self.policies: Dict[str, Dict[str, Any]] = {}
        for page in pages:
            self.users.extend(page.get('UserDetailList', []) or [])
            for group in page.get('GroupDetailList', []) or []:
                self.groups[group['GroupName']] = group
            self.roles.extend(page.get('RoleDetailList', []) or [])
            for policy in page.get('Policies', []) or []:
                self.policies[policy['Arn']] = policy

    def policy_document(self, arn: str) -> Optional[Any]:
        """Default-version document of a customer-managed policy (None if unknown)."""
        policy = self.policies.get(arn)
        if not policy:
            return None
        for version in policy.get('PolicyVersionList', []) or []:
            if version.get('IsDefaultVersion') or version.get('VersionId') == policy.get('DefaultVersionId'):
                return version.get('Document')
        return None

    def user_groups(self, user: Dict[str, Any]) -> List[Dict[str, Any]]:
        return [self.groups[name] for name in user.get('GroupList', []) or [] if name in self.groups]


class _NotASnapshot(Exception):
    """The answer is not a GetAccountAuthorizationDetails result (fallback, not an error)."""


def _fetch(iam) -> AuthzSnapshot:
    pages = list(iam.get_paginator('get_account_authorization_details').paginate(
        Filter=['User', 'Role', 'Group', 'LocalManagedPolicy']))
    if not any(isinstance(p, dict) and 'UserDetailList' in p for p in pages):
        # Every real answer carries UserDetailList (possibly empty); anything
        # else is not a usable snapshot, so the per-resource path runs.
        raise _NotASnapshot()
    return AuthzSnapshot(pages)


def snapshot(session, iam) -> Optional[AuthzSnapshot]:
    """The account's IAM snapshot (cached per credentials), or None to fall back."""
    key = _session_key(session)
    if key is None:
        return _safe_fetch(iam)
    # One fetch per account even when several IAM checks start at once (the
    # others wait on that account's lock, then hit the cache); different
    # accounts of an organization scan fetch in parallel.
    with _LOCK:
        lock = _KEY_LOCKS.setdefault(key, threading.Lock())
    with lock:
        cached = _CACHE.get(key)
        now = time.monotonic()
        if cached and now - cached[0] < _TTL_SECONDS:
            return cached[1]
        snap = _safe_fetch(iam)
        if snap is not None:
            with _LOCK:
                _evict_expired(now, keep=key)
                _CACHE[key] = (now, snap)
        return snap


def _evict_expired(now: float, keep: str) -> None:
    """Drop expired snapshots (and their locks): an organization scan must not
    hold every account's IAM inventory for the whole process. Caller holds _LOCK."""
    for stale in [k for k, (stamp, _) in _CACHE.items() if k != keep and now - stamp >= _TTL_SECONDS]:
        del _CACHE[stale]
        lock = _KEY_LOCKS.get(stale)
        if lock is not None and not lock.locked():
            del _KEY_LOCKS[stale]


def _safe_fetch(iam) -> Optional[AuthzSnapshot]:
    try:
        return _fetch(iam)
    except _NotASnapshot:
        return None
    except Exception as exc:
        if not is_permission_error(exc):
            record_check_error(exc)  # visible, then the per-resource path runs
        return None


def aws_managed_document(iam, arn: str) -> Any:
    """Default-version document of an AWS-managed policy, cached by ARN.

    GetAccountAuthorizationDetails is asked for LocalManagedPolicy only (the
    ~1 300 AWS-managed policies would add megabytes per account), so the
    AWS-managed policies a principal actually has are read here, once per scan.
    Errors propagate to the caller (handle_check_error).
    """
    with _LOCK:
        lock = _AWS_MANAGED_LOCKS.setdefault(arn, threading.Lock())
    with lock:
        cached = _AWS_MANAGED.get(arn)
        now = time.monotonic()
        if cached and now - cached[0] < _TTL_SECONDS:
            return cached[1]
        version = iam.get_policy(PolicyArn=arn)['Policy']['DefaultVersionId']
        document = iam.get_policy_version(PolicyArn=arn, VersionId=version)['PolicyVersion']['Document']
        _AWS_MANAGED[arn] = (now, document)
        return document


def clear_cache() -> None:
    """Forget every snapshot (tests; a new scan in the same process)."""
    with _LOCK:
        _CACHE.clear()
        _KEY_LOCKS.clear()
        _AWS_MANAGED.clear()
        _AWS_MANAGED_LOCKS.clear()
