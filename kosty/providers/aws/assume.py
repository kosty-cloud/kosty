"""AssumeRole sessions whose credentials refresh themselves.

The credentials of an assumed role last one hour by default (and at most one
hour when the caller is itself a role session). A full audit of a large
account, or an organization scan, can run longer: every call made after the
expiry failed with ExpiredToken. The sessions built here use botocore's
RefreshableCredentials, which call AssumeRole again shortly before expiry.

With MFA, refreshing would need a new token code, so those credentials are
static (the documented ``duration_seconds`` then bounds the scan).
"""

import functools
import threading
from typing import Any, Optional

import boto3
import botocore.session
from botocore.credentials import RefreshableCredentials


def _fetcher(sts, params):
    def fetch():
        creds = sts.assume_role(**params)['Credentials']
        expiry = creds['Expiration']
        return {
            'access_key': creds['AccessKeyId'],
            'secret_key': creds['SecretAccessKey'],
            'token': creds['SessionToken'],
            'expiry_time': expiry.isoformat() if hasattr(expiry, 'isoformat') else str(expiry),
        }
    return fetch


# Set on a loader whose model loads are serialized (_serialize_cold_loads): wrapped once.
_LOAD_LOCK = '_kosty_load_lock'
_WRAP_LOCK = threading.Lock()


def _serialize_cold_loads(loader: Any) -> Any:
    """Make the model loads of the shared *loader* one at a time, and return it.

    botocore's loader caches what it parses (instance_cache) without a lock: the threads of
    many accounts starting at once all missed the empty cache and parsed the same files
    side by side (50 accounts at once: 549 parses of 122 files, one model 66 times, peaks
    up to 1.9 GB). load_service_model and load_data_with_path (the two that read files) now
    take one re-entrant lock: the first caller parses, the others wait and read the cache.
    Re-entrant because load_service_model itself calls load_data_with_path. Wrapped once
    per loader (the sentinel), however many accounts share it.

    A wrapped loader holds an RLock (and closures over it), so it can no longer be deep-copied
    or pickled: kosty does neither; only a library caller copying the session's loader would
    notice.
    """
    with _WRAP_LOCK:
        if getattr(loader, _LOAD_LOCK, None) is not None:
            return loader
        lock = threading.RLock()
        for name in ('load_service_model', 'load_data_with_path'):
            method = getattr(loader, name)

            def locked(*args, _method=method, **kwargs):
                with lock:
                    return _method(*args, **kwargs)
            setattr(loader, name, functools.wraps(method)(locked))
        setattr(loader, _LOAD_LOCK, lock)
    return loader


def _botocore_session(session: Any) -> Any:
    """The botocore Session behind a boto3 *session* (or a kosty wrapper of one); None for
    anything else (a test double)."""
    from boto3.session import Session   # the class itself: boto3.Session may be a test double
    core = getattr(session, '_session', None)
    if isinstance(core, Session):   # a kosty wrapper around the boto3 session
        core = getattr(core, '_session', None)
    return core if isinstance(core, botocore.session.Session) else None


def serialize_model_loads(session: Any) -> None:
    """Serialize the cold model loads of *session*'s loader (_serialize_cold_loads) before its
    checks start: the threads of the first account (the management account of an
    organization scan, or a single account) started together on the empty cache and parsed
    the same models side by side, before any assumed session had wrapped the loader."""
    core = _botocore_session(session)
    if core is None:
        return
    try:
        _serialize_cold_loads(core.get_component('data_loader'))
    except Exception:  # noqa: BLE001 - the loads are then only not serialized
        return


def _drop_repeated_search_paths(loader: Any) -> None:
    """boto3 appends its own data directory to the loader of every Session it builds: on the
    shared loader the list grew by one entry per account (each one searched again on a
    miss). Repeated entries are dropped, the order kept."""
    lock = getattr(loader, _LOAD_LOCK, None)
    if lock is None:
        return
    with lock:   # no load is walking the list meanwhile
        paths = loader.search_paths
        unique = list(dict.fromkeys(paths))
        if len(unique) != len(paths):
            paths[:] = unique


def _shared_data_loader(base_session: Any, data_path: Any) -> Any:
    """The base session's botocore data loader (the service-model cache), for an assumed
    session resolving *data_path*; None when it cannot be shared.

    Each new botocore Session has its own loader, so every assumed account
    parsed the service models of all its clients again: about 150 MB per
    account scanned at once in an organization scan (--max-accounts 10 took
    2 GB). The loader only reads botocore's JSON data files (models,
    endpoints) and caches them; credentials, config and clients stay on each
    session. Sessions already share one loader across the check threads of
    an account, so sharing it across accounts adds no new kind of concurrent
    use. Not shared when the base session resolves another data_path
    (AWS_DATA_PATH / the profile's data_path), nor when the base is not a
    botocore-backed session.
    """
    base_core = _botocore_session(base_session)
    if base_core is None:
        return None
    try:
        if base_core.get_config_variable('data_path') != data_path:
            return None
        return _serialize_cold_loads(base_core.get_component('data_loader'))
    except Exception:  # noqa: BLE001 - the assumed session then keeps its own loader
        return None


def assumed_session(base_session: Any, role_arn: str, session_name: str, region: Optional[str],
                    duration_seconds: int = 3600, external_id: Optional[str] = None,
                    serial_number: Optional[str] = None, token_code: Optional[str] = None) -> boto3.Session:
    """A boto3 Session for *role_arn*, in *region*, with refreshing credentials.

    STS is called in *region* (GovCloud / China roles cannot be assumed on the
    global endpoint). Errors of the first AssumeRole propagate to the caller.
    """
    from kosty.providers.aws.error_utils import refuse_html_pages
    sts = base_session.client('sts', region_name=region) if region else base_session.client('sts')
    refuse_html_pages(sts)   # a proxy's 200 page: AssumeRoleResult KeyError (exit 3)
    params = {'RoleArn': role_arn, 'RoleSessionName': session_name, 'DurationSeconds': duration_seconds}
    if external_id:
        params['ExternalId'] = external_id
    # The base session's profile, never the environment's AWS_PROFILE: a stale
    # value raised ProfileNotFound after a successful AssumeRole.
    core = botocore.session.Session(session_vars={'profile': (None, None, None, None)})
    profile = getattr(base_session, 'profile_name', None)
    if isinstance(profile, str) and profile != 'default' and profile in core.available_profiles:
        core.set_config_variable('profile', profile)
    if region:
        core.set_config_variable('region', region)
    loader = _shared_data_loader(base_session, core.get_config_variable('data_path'))
    if loader is not None:
        core.register_component('data_loader', loader)
    if serial_number and token_code:
        params['SerialNumber'] = serial_number
        params['TokenCode'] = token_code
        creds = sts.assume_role(**params)['Credentials']
        core.set_credentials(creds['AccessKeyId'], creds['SecretAccessKey'], creds['SessionToken'])
        return _session_of(core, loader)
    fetch = _fetcher(sts, params)
    credentials = RefreshableCredentials.create_from_metadata(
        metadata=fetch(), refresh_using=fetch, method='sts-assume-role')
    # botocore refreshes 15 minutes (advisory) / 10 minutes (mandatory) before
    # expiry: with 900-second credentials every request was "due" and called
    # AssumeRole again. Scale the windows to the session length.
    credentials._advisory_refresh_timeout = min(15 * 60, duration_seconds // 3)
    credentials._mandatory_refresh_timeout = min(10 * 60, duration_seconds // 6)
    core._credentials = credentials
    return _session_of(core, loader)


def _session_of(botocore_session: botocore.session.Session, loader: Any) -> boto3.Session:
    """The boto3 Session of *botocore_session* (refusing a proxy's HTML pages); a shared
    *loader* keeps one copy of each search path."""
    from kosty.providers.aws.error_utils import session_refuses_html_pages
    session = session_refuses_html_pages(boto3.Session(botocore_session=botocore_session))
    if loader is not None:
        _drop_repeated_search_paths(loader)
    return session
