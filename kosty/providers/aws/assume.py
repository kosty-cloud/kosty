"""AssumeRole sessions whose credentials refresh themselves.

The credentials of an assumed role last one hour by default (and at most one
hour when the caller is itself a role session). A full audit of a large
account, or an organization scan, can run longer: every call made after the
expiry failed with ExpiredToken. The sessions built here use botocore's
RefreshableCredentials, which call AssumeRole again shortly before expiry.

With MFA, refreshing would need a new token code, so those credentials are
static (the documented ``duration_seconds`` then bounds the scan).
"""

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


def assumed_session(base_session: Any, role_arn: str, session_name: str, region: Optional[str],
                    duration_seconds: int = 3600, external_id: Optional[str] = None,
                    serial_number: Optional[str] = None, token_code: Optional[str] = None) -> boto3.Session:
    """A boto3 Session for *role_arn*, in *region*, with refreshing credentials.

    STS is called in *region* (GovCloud / China roles cannot be assumed on the
    global endpoint). Errors of the first AssumeRole propagate to the caller.
    """
    from kosty.providers.aws.error_utils import refuse_html_pages, session_refuses_html_pages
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
    if serial_number and token_code:
        params['SerialNumber'] = serial_number
        params['TokenCode'] = token_code
        creds = sts.assume_role(**params)['Credentials']
        core.set_credentials(creds['AccessKeyId'], creds['SecretAccessKey'], creds['SessionToken'])
        return session_refuses_html_pages(boto3.Session(botocore_session=core))
    fetch = _fetcher(sts, params)
    credentials = RefreshableCredentials.create_from_metadata(
        metadata=fetch(), refresh_using=fetch, method='sts-assume-role')
    # botocore refreshes 15 minutes (advisory) / 10 minutes (mandatory) before
    # expiry: with 900-second credentials every request was "due" and called
    # AssumeRole again. Scale the windows to the session length.
    credentials._advisory_refresh_timeout = min(15 * 60, duration_seconds // 3)
    credentials._mandatory_refresh_timeout = min(10 * 60, duration_seconds // 6)
    core._credentials = credentials
    return session_refuses_html_pages(boto3.Session(botocore_session=core))
