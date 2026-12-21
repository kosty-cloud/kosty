"""Reusable offline AWS stubbing helpers for check tests.

Every helper builds a *real* boto3 client with dummy credentials and wraps it in
``botocore.stub.Stubber``. Stubber validates each queued response and each
expected-parameter dict against the service's own API model, so a test that
stubs a wrong response key or forgets a required request parameter fails —
which is exactly how a check calling an API incorrectly gets caught offline.

No network or STS call is ever made: the Stubber intercepts the request before
it is sent, and an unexpected call raises ``StubResponseError`` instead.

Typical use in a test::

    from tests.aws_stubs import StubbedAWS

    def test_something():
        aws = StubbedAWS()
        aws.stub('ec2').add_response('describe_security_groups', {...})
        with aws:
            findings = check_fn(session=aws.session, region=aws.region)
        assert ...

``StubbedAWS`` stubs STS ``get_caller_identity`` automatically (every check
resolves its account id through ``session_utils.get_account_id``) and asserts
on exit that every queued response was consumed.
"""

from contextlib import ExitStack
from typing import Dict, Iterable, List, Optional, Tuple
from unittest.mock import MagicMock

import boto3
from botocore.stub import Stubber

REGION = "us-east-1"
ACCOUNT_ID = "123456789012"


def make_client(service: str, region: str = REGION):
    """Return a real boto3 client with dummy credentials (never used on the wire)."""
    return boto3.client(
        service,
        region_name=region,
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
    )


# Guard state of the hand-made sessions (dispatch_session / strict_clients) and
# of the RecordingStubbers StubbedAWS does not own: reset before every test and
# checked after it by the autouse fixture in tests/conftest.py.
_MISSING_SERVICES: List[str] = []
_UNOWNED_STUBBERS: List["RecordingStubber"] = []


def reset_guard() -> None:
    """Forget the gaps recorded by the previous test (conftest calls it)."""
    del _MISSING_SERVICES[:]
    del _UNOWNED_STUBBERS[:]


def assert_no_silent_aws_gaps() -> None:
    """Fail when, outside StubbedAWS, a check asked a hand-made session for a
    service the test did not provide, or a RecordingStubber refused a call:
    both errors are contained by the checks (handle_check_error), so the test
    passed while part of the check never ran."""
    missing = sorted(set(_MISSING_SERVICES))
    refused = [r for stub in _UNOWNED_STUBBERS for r in stub.refused
               if r.split(':', 1)[0] not in stub.allowed_refused]
    reset_guard()
    assert not missing, (
        f"the check asked for AWS service(s) {missing} the test's session does not provide: "
        f"provide them, or strict_clients(..., allow=...) when the test means it")
    assert not refused, (
        f"the check made AWS calls the test did not stub (contained by the check): {refused[:5]}: "
        f"stub them, or RecordingStubber(client, allow_refused=...) when the test means it")


class RecordingStubber(Stubber):
    """A Stubber that remembers the calls it refused (operation not queued,
    wrong order, wrong parameters): a check contains those errors
    (handle_check_error), so the test passed while part of the check never
    ran. StubbedAWS fails the test on them in __exit__; for a stubber
    StubbedAWS does not own, the conftest guard fails the test after it.
    *allow_refused*: operation names (e.g. 'GetBucketPolicy') a test
    deliberately leaves unstubbed."""

    def __init__(self, client, allow_refused: Iterable[str] = ()):
        super().__init__(client)
        self.refused = []
        self.allowed_refused = set(allow_refused)
        _UNOWNED_STUBBERS.append(self)

    def _owned(self) -> "RecordingStubber":
        """StubbedAWS checks this stubber itself (with its own allow-list)."""
        if self in _UNOWNED_STUBBERS:
            _UNOWNED_STUBBERS.remove(self)
        return self

    def _record(self, model, exc):
        entry = f"{model.name}: {type(exc).__name__}: {exc}"
        if not self.refused or self.refused[-1] != entry:   # params calls call_order: once
            self.refused.append(entry)

    def _assert_expected_call_order(self, model, params):
        try:
            return super()._assert_expected_call_order(model, params)
        except Exception as exc:
            self._record(model, exc)
            raise

    def _assert_expected_params(self, model, params, context, **kwargs):
        try:
            return super()._assert_expected_params(model, params, context, **kwargs)
        except Exception as exc:
            self._record(model, exc)
            raise


def stubbed_client(service: str, region: str = REGION) -> Tuple[object, Stubber]:
    """Return ``(client, Stubber)`` for *service*; activate with ``with stub:``."""
    client = make_client(service, region)
    return client, RecordingStubber(client)


def sts_stub(account_id: str = ACCOUNT_ID, region: str = REGION) -> Tuple[object, Stubber]:
    """Return an STS client stubbed to answer one get_caller_identity call."""
    client, stub = stubbed_client("sts", region)
    stub.add_response(
        "get_caller_identity",
        {"Account": account_id, "UserId": "AIDATEST",
         "Arn": f"arn:aws:iam::{account_id}:user/test"},
    )
    return client, stub


def strict_clients(clients: Dict[str, object], allow: Iterable[str] = ()):
    """``session.client`` side effect returning ``clients[service]``.

    Extra args/kwargs (``region_name=``, ``config=``) are ignored. A service that
    was not provided raises ``KeyError`` naming it, which the check contains
    (handle_check_error): it is also recorded, and the conftest guard fails
    the test after it, unless the service is in *allow* (a test that means it).
    """
    allowed = set(allow)

    def _client(service, *args, **kwargs):
        if service not in clients:
            if service not in allowed:
                _MISSING_SERVICES.append(service)
            raise KeyError(f"test did not stub AWS service {service!r}")
        return clients[service]

    return _client


def dispatch_session(clients: Dict[str, object], allow: Iterable[str] = ()) -> MagicMock:
    """MagicMock session whose ``.client(service, ...)`` returns ``clients[service]``
    (a missing service fails the test: see :func:`strict_clients`)."""
    session = MagicMock()
    session.client.side_effect = strict_clients(clients, allow)
    return session


class StubbedAWS:
    """Bundle of stubbed clients behind one fake session.

    Clients are created lazily by :meth:`stub`. A client for a service that is
    keyed by region (e.g. ``wafv2`` in us-east-1 for CloudFront scope) can be
    shared: the session returns the same client whatever ``region_name`` the
    check passes, which keeps tests simple. Use :meth:`stub_regional` when the
    test must tell regions apart.
    """

    def __init__(self, region: str = REGION, account_id: str = ACCOUNT_ID,
                 stub_sts: bool = True):
        self.region = region
        self.account_id = account_id
        self._clients: Dict[str, object] = {}
        self._regional: Dict[Tuple[str, str], object] = {}
        self._stubs = []
        self._stack: Optional[ExitStack] = None
        if stub_sts:
            client, stub = sts_stub(account_id, region)
            stub._owned()
            # get_account_id caches per session, but tests may clear the cache;
            # allow several identity lookups.
            for _ in range(4):
                stub.add_response(
                    "get_caller_identity",
                    {"Account": account_id, "UserId": "AIDATEST",
                     "Arn": f"arn:aws:iam::{account_id}:user/test"},
                )
            self._clients["sts"] = client
            self._sts_stub = stub
        else:
            self._sts_stub = None
        self.session = MagicMock()
        self.session.client.side_effect = self._client
        # services a check asked for but the test did not stub: the KeyError is
        # contained by the check (handle_check_error), so the test passed while
        # part of the check never ran; __exit__ fails the test instead
        self.unstubbed = []
        self._allowed_unstubbed = set()
        self._allowed_refused = set()

    def no_account_public_access_block(self):
        """The account has no S3 Block Public Access configuration (s3control)."""
        self.stub("s3control").add_client_error("get_public_access_block", "NoSuchPublicAccessBlockConfiguration",
                                                expected_params={"AccountId": self.account_id})
        return self

    def no_iam_authorization_details(self):
        """GetAccountAuthorizationDetails is denied: the IAM checks take their
        per-resource path (ListUsers, ListRoles ...). Queue it first on iam."""
        self.stub("iam").add_client_error(
            "get_account_authorization_details", "AccessDenied", "not authorized", 403,
            expected_params={"Filter": ["User", "Role", "Group", "LocalManagedPolicy"]})
        return self

    def bedrock_in_use(self):
        """Bedrock metrics in the region (the AI checks' usage probe answers yes)."""
        self.stub("cloudwatch").add_response("list_metrics", {"Metrics": [
            {"Namespace": "AWS/Bedrock", "MetricName": "Invocations", "Dimensions": []}]},
            {"Namespace": "AWS/Bedrock"})
        return self

    def no_classic_load_balancers(self):
        """No Classic Load Balancer in the region (the lb checks read them too)."""
        self.stub("elb").add_response("describe_load_balancers", {"LoadBalancerDescriptions": []})
        return self

    def allow_unstubbed(self, *services):
        """Services a test deliberately leaves unstubbed (the check must cope)."""
        self._allowed_unstubbed.update(services)
        return self

    def allow_unstubbed_calls(self, *operations):
        """Operations (e.g. 'GetPublicAccessBlock') a test deliberately leaves unstubbed."""
        self._allowed_refused.update(operations)
        return self

    def _client(self, service, *args, **kwargs):
        region = kwargs.get("region_name") or (args[0] if args else None)
        if (service, region) in self._regional:
            return self._regional[(service, region)]
        if service not in self._clients:
            if service not in self._allowed_unstubbed:
                self.unstubbed.append(service)
            raise KeyError(f"test did not stub AWS service {service!r}")
        return self._clients[service]

    def stub(self, service: str) -> Stubber:
        """Return the Stubber for *service*, creating the client on first use."""
        if service not in self._clients:
            client, stub = stubbed_client(service, self.region)
            stub._owned()
            self._clients[service] = client
            self._stubs.append(stub)
            client._kosty_stub = stub  # type: ignore[attr-defined]
            if self._stack is not None:  # created inside an active `with`
                self._stack.enter_context(stub)
        return self._clients[service]._kosty_stub  # type: ignore[attr-defined]

    def stub_regional(self, service: str, region: str) -> Stubber:
        """Return a Stubber for *service* only served when ``region_name == region``."""
        key = (service, region)
        if key not in self._regional:
            client, stub = stubbed_client(service, region)
            stub._owned()
            self._regional[key] = client
            self._stubs.append(stub)
            client._kosty_stub = stub  # type: ignore[attr-defined]
            if self._stack is not None:
                self._stack.enter_context(stub)
        return self._regional[key]._kosty_stub  # type: ignore[attr-defined]

    def client(self, service: str):
        """Return the underlying client (for assertions on call counts etc.)."""
        return self._clients[service]

    def __enter__(self):
        from kosty.providers.aws import session_utils
        session_utils._cache.clear()
        session_utils._partition_cache.clear()
        # caches keyed by str(credentials): a MagicMock id can be reused by the
        # next StubbedAWS of the same test (bedrock-010 failed ~1.5% of runs)
        from kosty.providers.aws.services.bedrock import _usage, _logs_insights
        from kosty.providers.aws.services.iam import _authz
        from kosty.providers.aws.services.s3 import _regions
        _usage.clear_cache()
        _logs_insights.clear_cache()   # application inference profiles (lot 173)
        _regions.clear_cache()   # bucket regions too (lot 144: one test, several bucket locations)
        with _authz._LOCK:   # the snapshots only: AWS-managed documents are shared on purpose
            _authz._CACHE.clear()
        self._stack = ExitStack()
        if self._sts_stub is not None:
            self._stack.enter_context(self._sts_stub)
        for stub in self._stubs:
            self._stack.enter_context(stub)
        return self

    def __exit__(self, exc_type, exc, tb):
        try:
            if exc_type is None:
                for stub in self._stubs:
                    stub.assert_no_pending_responses()
                assert not self.unstubbed, (
                    f"the check called unstubbed AWS service(s) {sorted(set(self.unstubbed))}: stub them, or "
                    f"aws.allow_unstubbed(...) when the test means it")
                stubs = self._stubs + ([self._sts_stub] if self._sts_stub is not None else [])
                refused = [r for stub in stubs for r in getattr(stub, 'refused', [])
                           if r.split(':', 1)[0] not in self._allowed_refused]
                assert not refused, (
                    f"the check made AWS calls the test did not stub (contained by the check): {refused[:5]}: "
                    f"stub them, or aws.allow_unstubbed_calls(...) when the test means it")
        finally:
            assert self._stack is not None
            self._stack.close()
            self._stack = None
            from kosty.providers.aws import session_utils
            session_utils._cache.clear()
        session_utils._partition_cache.clear()
        return False


def stub_metric_data(stub: Stubber, queries, values, period: int, stat: str) -> None:
    """Queue one GetMetricData answer for *queries*, pinning the exact queries.

    *queries* is a list of ``(namespace, metric_name, dimensions)`` in the order
    the check builds them (ids q0, q1, ...); *values* the list of datapoint
    values returned for each query.
    """
    from botocore.stub import ANY
    metric_queries = [{
        'Id': f'q{i}',
        'MetricStat': {'Metric': {'Namespace': ns, 'MetricName': name, 'Dimensions': list(dims)},
                       'Period': period, 'Stat': stat},
        'ReturnData': True,
    } for i, (ns, name, dims) in enumerate(queries)]
    results = [{'Id': f'q{i}', 'Values': list(v), 'StatusCode': 'Complete'} for i, v in enumerate(values)]
    stub.add_response('get_metric_data', {'MetricDataResults': results},
                      {'MetricDataQueries': metric_queries, 'StartTime': ANY, 'EndTime': ANY})


def stub_ec2_network(stub: Stubber, instance_ids, bytes_per_day: float = 1e5, days: int = 7) -> None:
    """Queue ec2-002's NetworkIn / NetworkOut answer (daily Sums) for its low-CPU instances.

    The default (100 kB a day each way) is well under the idle limit of 5 MB a
    day: the instance stays idle, as before ec2-002 read the network (lot 135).
    """
    stub_metric_data(stub, [("AWS/EC2", name, [{"Name": "InstanceId", "Value": instance_id}])
                            for instance_id in instance_ids for name in ("NetworkIn", "NetworkOut")],
                     [[bytes_per_day] * days for _id in instance_ids for _name in ("NetworkIn", "NetworkOut")],
                     86400, "Sum")
