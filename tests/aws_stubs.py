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
from typing import Dict, Optional, Tuple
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


def stubbed_client(service: str, region: str = REGION) -> Tuple[object, Stubber]:
    """Return ``(client, Stubber)`` for *service*; activate with ``with stub:``."""
    client = make_client(service, region)
    return client, Stubber(client)


def sts_stub(account_id: str = ACCOUNT_ID, region: str = REGION) -> Tuple[object, Stubber]:
    """Return an STS client stubbed to answer one get_caller_identity call."""
    client, stub = stubbed_client("sts", region)
    stub.add_response(
        "get_caller_identity",
        {"Account": account_id, "UserId": "AIDATEST",
         "Arn": f"arn:aws:iam::{account_id}:user/test"},
    )
    return client, stub


def dispatch_session(clients: Dict[str, object]) -> MagicMock:
    """MagicMock session whose ``.client(service, ...)`` returns ``clients[service]``.

    Extra args/kwargs (``region_name=``, ``config=``) are ignored. Asking for a
    service that was not provided raises ``KeyError`` naming it, so a check that
    calls an unexpected service fails loudly.
    """
    session = MagicMock()

    def _client(service, *args, **kwargs):
        if service not in clients:
            raise KeyError(f"test did not stub AWS service {service!r}")
        return clients[service]

    session.client.side_effect = _client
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

    def no_account_public_access_block(self):
        """The account has no S3 Block Public Access configuration (s3control)."""
        self.stub("s3control").add_client_error("get_public_access_block", "NoSuchPublicAccessBlockConfiguration",
                                                expected_params={"AccountId": self.account_id})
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
