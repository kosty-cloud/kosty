"""Offline "contract" harness: run any check against real boto3 clients whose
responses are generated from the botocore output shapes.

How it works
------------
Every client the check creates is a real boto3 client (dummy credentials).
botocore validates the request parameters against the service model *before*
the ``before-call`` event; our handler on that event short-circuits the HTTP
call and returns a response built from the operation's output shape. So a check
that calls an operation that does not exist, passes an unknown / missing
parameter, or reads a key the API never returns is caught without any AWS
access.

Two response modes:

* ``empty`` — every list is empty, every optional member present;
* ``one``   — every list holds one generated element, so the check walks its
  per-resource logic (loops, nested lookups, finding construction).

Generated values follow simple, realistic rules (ARNs look like ARNs, policy
documents are JSON, dates are old timestamps, enums take their first value)
so checks can parse them. Pagination tokens are never generated, so paginated
calls end after one page.
"""

import json
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List
from unittest.mock import MagicMock

import boto3
from botocore.awsrequest import AWSResponse

ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
OLD = datetime.now(timezone.utc) - timedelta(days=400)

_TOKEN_NAMES = {'nexttoken', 'nextmarker', 'marker', 'position', 'continuationtoken', 'nextcontinuationtoken',
                'paginationtoken', 'nextpagetoken', 'lastevaluatedtablename', 'exclusivestarttablename'}


def _string(name: str, shape) -> str:
    enum = getattr(shape, 'enum', None)
    if enum:
        return enum[0]
    lname = name.lower()
    if lname in _TOKEN_NAMES:
        return None  # never a next page
    if 'policy' in lname or 'document' in lname:
        return json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
             "Action": "s3:GetObject", "Resource": "*"}]})
    if lname.endswith('arn') or lname == 'arn':
        return f"arn:aws:svc:{REGION}:{ACCOUNT_ID}:resource/{name.lower()}-1"
    if 'date' in lname or lname.endswith('time') or 'timestamp' in lname or lname == 'lastmodified':
        return OLD.strftime('%Y-%m-%dT%H:%M:%S.000Z')
    if 'region' in lname or lname == 'locationconstraint':
        return REGION
    if 'account' in lname and 'id' in lname:
        return ACCOUNT_ID
    if lname.endswith('url'):
        return f"https://example.{REGION}.amazonaws.com/{ACCOUNT_ID}/item-1"
    if lname in ('cidrip', 'cidr', 'cidrblock'):
        return "10.0.0.0/16"
    if lname == 'cidripv6':
        return "fd00::/64"
    if 'version' in lname:
        return "1.0"
    min_len = shape.metadata.get('min', 0) if hasattr(shape, 'metadata') else 0
    value = f"{name.lower()}-1"
    return value if len(value) >= min_len else value.ljust(min_len, 'x')


def generate(shape, name: str = '', mode: str = 'one', depth: int = 0) -> Any:
    """A value for *shape* (botocore Shape) suitable as a parsed response."""
    if shape is None or depth > 12:
        return None
    type_name = shape.type_name
    if type_name == 'structure':
        result = {}
        for member_name, member in shape.members.items():
            if member.metadata.get('location'):  # headers / status codes
                continue
            value = generate(member, member_name, mode, depth + 1)
            if value is not None:
                result[member_name] = value
        return result
    if type_name == 'list':
        if mode == 'empty' or depth > 8:
            return []
        item = generate(shape.member, name, mode, depth + 1)
        return [] if item is None else [item]
    if type_name == 'map':
        return {}
    if type_name == 'string':
        return _string(name, shape)
    if type_name in ('integer', 'long'):
        return 1
    if type_name in ('float', 'double'):
        return 1.0
    if type_name == 'boolean':
        return False
    if type_name == 'timestamp':
        return OLD
    if type_name == 'blob':
        return b''
    return None


# boto3 clients are expensive to build (model loading); they are shared by
# every FakeAWS and answer for whichever FakeAWS is active.
_CLIENTS: Dict[tuple, Any] = {}
_ACTIVE: List["FakeAWS"] = []


def _respond(model, params, **kwargs):
    fake = _ACTIVE[-1]
    service = model.service_model.service_name
    fake.calls.append((service, model.name))
    http = AWSResponse('https://contract.test', 200, {}, None)
    if service == 'sts' and model.name == 'GetCallerIdentity':
        return (http, {"Account": ACCOUNT_ID, "UserId": "AIDA",
                       "Arn": f"arn:aws:iam::{ACCOUNT_ID}:user/test"})
    output = generate(model.output_shape, model.name, fake.mode) if model.output_shape else {}
    return (http, output or {})


class FakeAWS:
    """Session whose clients answer every operation from the botocore model.

    Use as a context manager. ``calls`` records (service, operation) for every
    API call that passed parameter validation.
    """

    def __init__(self, mode: str = 'one'):
        self.mode = mode
        self.calls: List[tuple] = []
        self.session = MagicMock()
        self.session.client.side_effect = self._client
        self.session.region_name = REGION
        self.session.get_credentials.return_value = None

    def __enter__(self):
        _ACTIVE.append(self)
        return self

    def __exit__(self, *exc):
        _ACTIVE.remove(self)
        return False

    def _client(self, service, *args, region_name=None, **kwargs):
        key = (service, region_name or REGION)
        if key not in _CLIENTS:
            client = boto3.client(service, region_name=key[1],
                                  aws_access_key_id="testing", aws_secret_access_key="testing")
            client.meta.events.register('before-call.*.*', _respond)
            _CLIENTS[key] = client
        return _CLIENTS[key]


@contextmanager
def no_sleep():
    """Logs Insights polling sleeps 1 s per round; skip it in tests."""
    import time
    original = time.sleep
    time.sleep = lambda s: None
    try:
        yield
    finally:
        time.sleep = original
