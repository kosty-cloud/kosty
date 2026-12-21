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
  per-resource logic (loops, nested lookups). Generated values (enums at
  their first value, old dates) rarely meet a check's condition, so this does
  not prove the finding path runs: each check needs a flagged / not-flagged
  test of its own (see tests/test_regress_lot30_check_coverage.py).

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


# Optional members whose presence makes the resource a different kind (an
# asynchronous SageMaker endpoint publishes no Invocations metric): generated
# resources are the common kind. An RDS instance with replicas of its own is a
# relay, not the leaf replica rds-003 judges (lot 157).
_KIND_MEMBERS = frozenset({'AsyncInferenceConfig', 'ReadReplicaDBInstanceIdentifiers',
                           'ReadReplicaDBClusterIdentifiers'})


def generate(shape, name: str = '', mode: str = 'one', depth: int = 0, n: int = 1) -> Any:
    """A value for *shape* (botocore Shape) suitable as a parsed response."""
    if shape is None or depth > 12:
        return None
    type_name = shape.type_name
    if type_name == 'structure':
        result = {}
        for member_name, member in shape.members.items():
            if member.metadata.get('location'):  # headers / status codes
                continue
            if member_name in _KIND_MEMBERS:  # would turn the resource into another kind
                continue
            value = generate(member, member_name, mode, depth + 1, n)
            if value is not None:
                result[member_name] = value
        return result
    if type_name == 'list':
        if mode == 'empty' or depth > 8:
            return []
        if mode == 'many' and depth <= 3:  # top-level inventories get n elements
            items = [_distinct(generate(shape.member, name, mode, depth + 1, n), i) for i in range(n)]
            return [i for i in items if i is not None]
        item = generate(shape.member, name, 'one' if mode == 'many' else mode, depth + 1, n)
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


def _remember_params(params, context, **kwargs):
    """Keep the API parameters: before-call only sees the serialized request."""
    context['contract_params'] = params


def _respond(model, params, context=None, **kwargs):
    fake = _ACTIVE[-1]
    service = model.service_model.service_name
    fake.calls.append((service, model.name))
    http = AWSResponse('https://contract.test', 200, {}, None)
    if service == 'sts' and model.name == 'GetCallerIdentity':
        return (http, {"Account": ACCOUNT_ID, "UserId": "AIDA",
                       "Arn": f"arn:aws:iam::{ACCOUNT_ID}:user/test"})
    if service == 'cloudwatch' and model.name == 'GetMetricData':
        # CloudWatch answers each query under the Id the caller gave it.
        queries = ((context or {}).get('contract_params') or {}).get('MetricDataQueries', [])
        values = fake.metric_values
        if values is None:
            values = [] if fake.mode == 'empty' else [1.0]
        return (http, {"MetricDataResults": [{"Id": q['Id'], "Label": q['Id'], "Values": list(values),
                                              "StatusCode": fake.metric_status} for q in queries]})
    output = generate(model.output_shape, model.name, fake.mode, n=fake.n) if model.output_shape else {}
    if service == 'logs' and model.name == 'GetQueryResults':
        # The status enum's first value is "Scheduled": a query that never
        # completes, which the Bedrock checks record as an error (lot 143).
        output['status'] = 'Complete'
    return (http, output or {})


def _distinct(value, index):
    """Make the i-th generated element unique (ids and names get a suffix)."""
    if isinstance(value, dict):
        return {k: (f"{v}-{index}" if isinstance(v, str) and (k.endswith(('Id', 'Name', 'Arn', 'ARN', 'Url'))
                                                               or k in ('id', 'name', 'arn'))
                    and not v.startswith('{') else v) for k, v in value.items()}
    if isinstance(value, str) and not value.startswith(('{', 'http')):
        return f"{value}-{index}"
    return value


class FakeAWS:
    """Session whose clients answer every operation from the botocore model.

    Use as a context manager. ``calls`` records (service, operation) for every
    API call that passed parameter validation.
    """

    def __init__(self, mode: str = 'one', n: int = 1, credentials: bool = False,
                 metric_status: str = 'Complete', metric_values=None):
        self.mode = mode
        self.n = n
        # GetMetricData answer for every query: StatusCode and Values
        # (default: [1.0], or [] in 'empty' mode).
        self.metric_status = metric_status
        self.metric_values = metric_values
        self.calls: List[tuple] = []
        self.session = MagicMock()
        self.session.client.side_effect = self._client
        self.session.region_name = REGION
        # With credentials the per-account caches (account id, IAM snapshot,
        # bucket regions) work as in a real scan; without, nothing is cached.
        if credentials:
            from botocore.credentials import Credentials
            self.session.get_credentials.return_value = Credentials("AKIACONTRACT", "secret")
        else:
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
            client.meta.events.register('before-parameter-build.*.*', _remember_params)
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
