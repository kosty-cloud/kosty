"""S3 Block Public Access lookups shared by the public-access checks.

IgnorePublicAcls neutralises public ACL grants and RestrictPublicBuckets
neutralises public bucket policies, at account level OR bucket level. A
bucket whose public grant is neutralised is not publicly reachable, so the
checks must not report it (only public exposure honoured this before).
"""

import re
from typing import Any, Dict

from kosty.providers.aws.error_utils import error_code, handle_check_error, is_absent_resource_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.policy_utils import is_public_allow_statement, restricts_caller, statements


def account_pab(session: Any, account_id: str, region: str) -> Dict[str, bool]:
    """Account-level Block Public Access settings ({} when not configured)."""
    try:
        s3control = session.client('s3control', region_name=region)
        return s3control.get_public_access_block(AccountId=account_id)['PublicAccessBlockConfiguration']
    except Exception as exc:
        if error_code(exc) != 'NoSuchPublicAccessBlockConfiguration':
            handle_check_error(exc)
        return {}


def bucket_pab(s3: Any, bucket: str) -> Dict[str, bool]:
    """Bucket-level Block Public Access settings ({} when not configured)."""
    try:
        return s3.get_public_access_block(Bucket=bucket)['PublicAccessBlockConfiguration']
    except Exception as exc:
        if error_code(exc) != 'NoSuchPublicAccessBlockConfiguration':
            handle_check_error(exc)
        return {}


def acls_ignored(account: Dict[str, bool], bucket: Dict[str, bool]) -> bool:
    return bool(account.get('IgnorePublicAcls') or bucket.get('IgnorePublicAcls'))


def policies_restricted(account: Dict[str, bool], bucket: Dict[str, bool]) -> bool:
    return bool(account.get('RestrictPublicBuckets') or bucket.get('RestrictPublicBuckets'))


def _this_account(value: Any, account_id: str) -> bool:
    """The bucket owner's account: its id, or ${aws:ResourceAccount} (the bucket's account)."""
    value = str(value).strip()
    return value == str(account_id) or value.lower() == '${aws:resourceaccount}'


def delegates_to_access_points(policy: Any, account_id: str) -> bool:
    """An Allow open to every principal whose only caller restriction is
    s3:DataAccessPointAccount = this account (or s3:DataAccessPointArn naming
    an access point of this account): the account's access points decide who
    gets in. Delegation to another account, or one also pinned to an org /
    account / VPC, opens nothing to the public through these access points."""
    for stmt in statements(policy):
        condition = stmt.get('Condition')
        if not (is_public_allow_statement(stmt) and isinstance(condition, dict)):
            continue
        delegated, rest = False, {}
        for operator, block in condition.items():
            if not isinstance(block, dict):
                continue
            for key, values in block.items():
                values = values if isinstance(values, list) else [values]
                if str(key).lower() == 's3:dataaccesspointaccount':
                    delegated = delegated or any(_this_account(v, account_id) for v in values)
                elif str(key).lower() == 's3:dataaccesspointarn':
                    # the variable holds a ':' itself: replaced before the fields are split
                    arns = [re.sub(r'\$\{aws:resourceaccount\}', str(account_id), str(v), flags=re.I) for v in values]
                    delegated = delegated or any(len(a.split(':')) > 4 and _this_account(a.split(':')[4], account_id)
                                                 for a in arns)
                else:
                    rest.setdefault(operator, {})[key] = values
        if delegated and not restricts_caller(rest):
            return True
    return False


def public_access_points(session: Any, account_id: str, bucket: str, region: str, unknown: list = None) -> list:
    """Internet-origin access points of *bucket* whose policy S3 calls public
    (GetAccessPointPolicyStatus) and whose own Block Public Access does not
    restrict it (RestrictPublicBuckets).

    *unknown*: when given, receives the names of the access points whose status or
    settings could not be read (the error is recorded either way)."""
    s3control = session.client('s3control', region_name=region)
    names = []
    for point in iter_items(s3control, 'list_access_points', 'AccessPointList', AccountId=account_id, Bucket=bucket):
        if point.get('NetworkOrigin') == 'VPC':
            continue   # reachable from that VPC only
        try:
            status = s3control.get_access_point_policy_status(AccountId=account_id, Name=point['Name'])
            if not (status.get('PolicyStatus') or {}).get('IsPublic'):
                continue
            detail = s3control.get_access_point(AccountId=account_id, Name=point['Name'])
        except Exception as exc:
            if not is_absent_resource_error(exc):   # no policy: nothing granted
                handle_check_error(exc)
                if unknown is not None:
                    unknown.append(point['Name'])
            continue
        if (detail.get('PublicAccessBlockConfiguration') or {}).get('RestrictPublicBuckets'):
            continue
        names.append(point['Name'])
    return names
