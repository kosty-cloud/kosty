"""Offline tests for kosty.providers.aws.session_utils._session_key.

Uses real botocore Credentials objects: the previous version of these tests
mocked a ``resolve()`` method that botocore does not have, which hid the fact
that the production code always fell back to ``id(session)``.
"""

import hashlib
from unittest.mock import MagicMock

import boto3
from botocore.credentials import Credentials, RefreshableCredentials

from kosty.providers.aws.session_utils import _session_key


def _session(access_key: str, token=None):
    return boto3.Session(aws_access_key_id=access_key, aws_secret_access_key="secret",
                         aws_session_token=token, region_name="us-east-1")


def test_session_key_uses_sha256_digest_not_raw_key():
    """The key is a sha256 digest of the access key, never the key itself."""
    access_key = "AKIAIOSFODNN7EXAMPLE"
    key = _session_key(_session(access_key))
    assert key == hashlib.sha256(access_key.encode()).hexdigest()[:16]
    assert "AKIA" not in key


def test_same_credentials_same_key_different_accounts_different_keys():
    assert _session_key(_session("AKIAAAAAAAAAAAAAAAA1")) == _session_key(_session("AKIAAAAAAAAAAAAAAAA1"))
    assert _session_key(_session("AKIAAAAAAAAAAAAAAAA1")) != _session_key(_session("AKIABBBBBBBBBBBBBBB2"))


def test_session_key_reads_refreshable_credentials():
    """Assumed-role / SSO sessions use RefreshableCredentials (frozen view)."""
    creds = RefreshableCredentials.create_from_metadata(
        {"access_key": "ASIAREFRESHREFRESH01", "secret_key": "s", "token": "t",
         "expiry_time": "2999-01-01T00:00:00Z"},
        refresh_using=lambda: {}, method="test")
    session = MagicMock()
    session.get_credentials.return_value = creds
    assert _session_key(session) == hashlib.sha256(b"ASIAREFRESHREFRESH01").hexdigest()[:16]


def test_plain_credentials_object():
    session = MagicMock()
    session.get_credentials.return_value = Credentials("AKIAPLAINPLAINPLAIN1", "s")
    assert _session_key(session) == hashlib.sha256(b"AKIAPLAINPLAINPLAIN1").hexdigest()[:16]


def test_no_credentials_means_no_key():
    """Without credentials nothing is cached (never an id()-based key)."""
    session = MagicMock()
    session.get_credentials.return_value = None
    assert _session_key(session) is None


def test_credential_lookup_failure_means_no_key():
    session = MagicMock()
    session.get_credentials.side_effect = RuntimeError("no creds")
    assert _session_key(session) is None
