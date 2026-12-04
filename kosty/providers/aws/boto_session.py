"""Session proxy that wires build_boto_config into client creation.

The ~150 check functions call ``session.client('svc', region_name=region)``
directly on a raw boto3 Session, so the botocore Config built by
``build_boto_config`` (connect/read timeouts, retries) never reached the
clients. Wrapping the session once at the engine's per-check boundary lets
those timeouts take effect without touching any check.

The proxy only injects ``config=`` when the caller did not pass one, and
delegates every other attribute (get_credentials, region_name, the sts client
used by session_utils.get_account_id, ...) straight to the wrapped session.
"""

from typing import Any

from kosty.core.config import build_boto_config


class TimeoutClientSession:
    """Wrap a boto3 Session so .client() gets the configured botocore Config.

    All attribute access other than ``client`` is delegated to the wrapped
    session, so the proxy is a transparent stand-in anywhere a boto3 Session
    is expected.
    """

    def __init__(self, session: Any, config_manager: Any = None):
        self._session = session
        self._config_manager = config_manager

    def client(self, *args, **kwargs):
        """Create a client, injecting the timeout Config unless one was given."""
        from kosty.providers.aws.error_utils import observe_aws_answers
        if 'config' not in kwargs:
            kwargs['config'] = build_boto_config(self._config_manager, _profile_retry_mode(self._session),
                                                 aws_max_attempts=_aws_max_attempts_set(self._session))
        client = self._session.client(*args, **kwargs)
        observe_aws_answers(client)   # a scan AWS answered nothing of exits 5 (engine)
        return client

    def __getattr__(self, name: str) -> Any:
        """Delegate any other attribute to the wrapped session."""
        return getattr(self._session, name)


def _profile_retry_mode(session: Any):
    """``retry_mode`` of the session's AWS profile (~/.aws/config), or None.

    An explicit Config overrides the profile, so it is read here and passed on
    rather than lost behind kosty's 'standard' default.
    """
    try:
        value = session._session.get_scoped_config().get('retry_mode')
    except Exception:
        return None
    return value if isinstance(value, str) else None


def _aws_max_attempts_set(session: Any) -> bool:
    """True when AWS_MAX_ATTEMPTS or the session profile's max_attempts is set."""
    import os
    if os.environ.get('AWS_MAX_ATTEMPTS'):
        return True
    try:
        value = session._session.get_scoped_config().get('max_attempts')
    except Exception:
        return False
    return isinstance(value, (str, int)) and str(value).strip() != ''


def wrap_session(session: Any, config_manager: Any = None) -> Any:
    """Return a TimeoutClientSession wrapping session, idempotently.

    An already-wrapped session is returned unchanged so org-mode assumed
    sessions and the sts client inside get_account_id are never double-wrapped.
    """
    if isinstance(session, TimeoutClientSession):
        return session
    return TimeoutClientSession(session, config_manager)
