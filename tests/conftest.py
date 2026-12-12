"""Shared pytest fixtures for offline plugin-loading tests.

Strictly offline: loading a check module runs its @register_check decorator
only — no boto3 client is constructed and no network/STS call is made. The
fixtures here are opt-in (not autouse) so existing tests keep their current
behavior; a test that wants deterministic plugin state requests them by name.
"""

# botocore resolves ~/.aws/models and its SSO / credential caches when these
# modules are imported: import them now, with the real HOME, so the isolation
# below must (and does) point them at the empty directory, in any test order.
import botocore.credentials  # noqa: E402,F401
import botocore.loaders  # noqa: E402,F401
import botocore.tokens  # noqa: E402,F401
import botocore.utils  # noqa: E402,F401

import os
import sys

import pytest

from kosty.core.registry import registry
from kosty.core.loader import PluginLoader

# Modules that bind EngineScanner at import (multi_profile_runner): imported
# here, before any test patches kosty.core.engine_scanner.EngineScanner,
# otherwise the first test to import them leaves its MagicMock bound for every
# later test (lot 23 / 33 / 41 tests failed after test_privilege_escalation_deep).
import kosty.core.multi_profile_runner  # noqa: E402,F401
import kosty.providers.aws.services.public_exposure.service  # noqa: E402,F401  (binds get_account_id)


def _configure_magic_methods_before_publishing() -> None:
    """Make MagicMock's lazy magic methods safe to first use from several threads.

    A MagicMock creates ``__iter__`` / ``__len__`` / ``__bool__`` ... on first use
    (unittest.mock.MagicProxy.create_mock, the same in Python 3.10 to 3.15) and
    sets it on the class BEFORE giving it its return value or side effect. The
    engine runs checks in a thread pool, and every check of a test given a
    MagicMock session shares one mock (``session.client(...)`` is one object for
    every service, ``client.describe_x()['Key']`` one for every key): a thread
    using the method in that window got a bare MagicMock instead. For ``__iter__``
    that is an iterator whose ``__next__`` never raises StopIteration, so the check
    looped forever, recording each step in mock_calls: the 3.10 suite hung (55 GB,
    the GC walking the heap; lot 158). Here the method is configured first and only
    then published, so another thread sees either the lazy proxy (and creates its
    own) or a ready method. Only the known shape is replaced: a Python whose
    create_mock differs keeps its own (tests/test_regress_lot158_tests.py then
    shows whether the race is still there).
    """
    from unittest import mock
    proxy = getattr(mock, 'MagicProxy', None)
    create_mock = getattr(proxy, 'create_mock', None)
    if getattr(create_mock, '__code__', None) is None or create_mock.__code__.co_names != (
            'name', 'parent', '_get_child_mock', 'setattr', '_set_return_value') or \
            ('name', '_new_name', '_new_parent') not in create_mock.__code__.co_consts:
        return

    def configured_create_mock(self):
        entry = self.name
        parent = self.parent
        m = parent._get_child_mock(name=entry, _new_name=entry, _new_parent=parent)
        mock._set_return_value(parent, m, entry)   # first: another thread may call it once published
        setattr(parent, entry, m)
        return m

    proxy.create_mock = configured_create_mock


_configure_magic_methods_before_publishing()


# Module-namespace prefix the native check files import under. Evicting these
# from sys.modules lets a subsequent load_directory re-execute them, which
# re-runs their @register_check against the (freshly cleared) registry.
_SERVICES_PREFIX = 'kosty.providers.aws.services'


def _services_dir() -> str:
    """Absolute path to the native plugin directory kosty/providers/aws/services."""
    here = os.path.dirname(__file__)
    return os.path.abspath(
        os.path.join(here, '..', 'kosty', 'providers', 'aws', 'services')
    )


def _evict_service_modules() -> None:
    """Drop every imported native check module from sys.modules.

    Registration is a side effect of importing a check module. Once a module is
    in sys.modules, neither a native `import` nor the loader re-executes it, so
    clearing only registry._checks would leave the registry empty with no way to
    repopulate it. Evicting the modules forces the next import/load to execute
    the file again and re-register its checks.
    """
    for name in [m for m in sys.modules if m.startswith(_SERVICES_PREFIX)]:
        del sys.modules[name]


@pytest.fixture
def clean_registry():
    """Snapshot and restore the global registry so tests don't leak checks.

    Clears registry._checks AND registry._warnings so each test starts from a
    deterministic empty state, and evicts the native check modules so a
    subsequent load repopulates the registry instead of short-circuiting on an
    already-imported module. Mirrors the snapshot/restore style used in
    test_engine_run_service.py.
    """
    saved_checks = dict(registry._checks)
    saved_warnings = list(registry._warnings)
    saved_modules = {name: mod for name, mod in sys.modules.items()
                     if name.startswith(_SERVICES_PREFIX)}
    registry._checks.clear()
    registry._warnings.clear()
    _evict_service_modules()
    try:
        yield registry
    finally:
        registry._checks.clear()
        registry._checks.update(saved_checks)
        registry._warnings.clear()
        registry._warnings.extend(saved_warnings)
        # Put back the modules whose checks were restored above, so a later
        # import reuses them instead of re-running their @register_check
        # (which would log a spurious duplicate-check_id warning).
        _evict_service_modules()
        sys.modules.update(saved_modules)


@pytest.fixture(scope="session")
def loaded_registry():
    """Load the real services directory once per session under a fresh loader.

    Offline: importing the check modules only executes their decorators.
    Yields the loader so tests can read its warnings/errors.
    """
    loader = PluginLoader()
    loader.load_directory(_services_dir())
    yield loader


_SOURCE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _source_tree_entries(root):
    """The files and directories under *root* (relative paths), hidden ones (.git, .pytest_cache,
    .coverage, .claude) and bytecode caches left out."""
    entries = set()
    for directory, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if not d.startswith('.') and d != '__pycache__']
        for name in dirs + [f for f in files if not f.startswith('.')]:
            entries.add(os.path.relpath(os.path.join(directory, name), root))
    return entries


@pytest.fixture(autouse=True, scope="session")
def _source_tree_left_unchanged():
    """The suite must write nothing in the source tree: a test writing reports from the
    current directory (the source root under pytest) left an empty output/ there (audit 50).
    Every report a test writes belongs in its tmp_path (monkeypatch.chdir). Fails the
    session (an error at teardown) naming what appeared."""
    before = _source_tree_entries(_SOURCE_ROOT)
    yield
    added = sorted(_source_tree_entries(_SOURCE_ROOT) - before)
    assert not added, f"the suite left these in the source tree {_SOURCE_ROOT}: {added[:20]}"


@pytest.fixture(autouse=True, scope="session")
def _registry_loaded_from_the_start(_isolate_aws_environment_for_the_session, loaded_registry):
    """Every test starts with the real checks registered, run alone or in the suite: a test
    relying on the checks an earlier test happened to load failed alone (lot 186: the ai
    audit total, "No Bedrock, SageMaker check is available"). A test that needs an empty or
    a different registry uses clean_registry."""
    yield


@pytest.fixture(autouse=True)
def _restore_signal_handlers():
    """kosty.cli.main() installs SIGINT / SIGTERM handlers: none may leak into
    the following tests."""
    import signal
    saved = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, getattr(signal, "SIGTERM", None)) if sig}
    from kosty.core import interrupts
    interrupts.reset()   # an interrupted main() in a previous test must not stop this one
    yield
    interrupts.reset()
    for sig, handler in saved.items():
        if signal.getsignal(sig) is not handler:
            signal.signal(sig, handler)


@pytest.fixture(autouse=True)
def _reset_kosty_caches():
    """Per-process caches (account ids, IAM snapshots, S3 bucket regions) must not
    leak from one test to the next."""
    from kosty.providers.aws import session_utils
    from kosty.providers.aws.services.iam import _authz
    from kosty.providers.aws.services.s3 import _regions
    from kosty.providers.aws.services.bedrock import _usage, _logs_insights
    from kosty.core import config
    session_utils._cache.clear()
    session_utils._partition_cache.clear()
    _authz.clear_cache()
    _regions.clear_cache()
    _usage.clear_cache()
    _logs_insights.clear_cache()   # application inference profiles resolved (lot 173)
    from kosty.core import engine_scanner
    from kosty.providers.aws import cloudwatch_utils
    # Warnings printed once per process: a test would not see its warning when an
    # earlier one printed the same (the same relative kosty.yaml, the same --days).
    warned = (config._WARNED, config._RETRY_MODE_WARNED, config._DUPLICATES_WARNED,
              cloudwatch_utils._CLAMP_WARNED, engine_scanner._PRINTED_WARNINGS)
    for printed in warned:
        printed.clear()
    yield
    session_utils._cache.clear()
    session_utils._partition_cache.clear()
    _authz.clear_cache()
    _regions.clear_cache()
    _usage.clear_cache()
    _logs_insights.clear_cache()
    for printed in warned:
        printed.clear()


_LEAKY_AWS_VARIABLES = (
    "AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_RETRY_MODE", "AWS_MAX_ATTEMPTS",
    # Credentials and endpoints of the shell: with exported keys, tests whose
    # session comes from the default chain reached the real STS (and could run
    # a real scan). Instance / container metadata is never probed either.
    "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN",
    "AWS_ROLE_ARN", "AWS_ROLE_SESSION_NAME", "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
    "AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_STS", "AWS_STS_REGIONAL_ENDPOINTS",
    "AWS_CA_BUNDLE", "AWS_USE_FIPS_ENDPOINT", "AWS_USE_DUALSTACK_ENDPOINT",
    # extra botocore models (an STS model without GetCallerIdentity failed 981 tests)
    "AWS_DATA_PATH",
    # legacy credentials file (OriginalEC2Provider) and the `aws login` cache
    "AWS_CREDENTIAL_FILE", "AWS_LOGIN_CACHE_DIRECTORY",
    # account-based endpoints: "required" fails every DynamoDB call without an account id
    "AWS_ACCOUNT_ID_ENDPOINT_MODE",
    # `aws configure export-credentials --format env` sets it: a past value
    # makes botocore refuse the fake keys of the tests ("still expired")
    "AWS_CREDENTIAL_EXPIRATION",
)


def _isolate(mp, empty):
    """Neutralise the developer's AWS environment with *mp* (a MonkeyPatch)."""
    for name in _LEAKY_AWS_VARIABLES:
        mp.delenv(name, raising=False)
    for name in list(os.environ):
        if name.lower().endswith('_proxy'):
            # HTTP(S)_PROXY / NO_PROXY of the shell: a malformed one is a configuration error
            # (lot 186), a valid one sent the fake 127.0.0.1 endpoints through the proxy
            mp.delenv(name, raising=False)
    mp.setenv("AWS_EC2_METADATA_DISABLED", "true")
    mp.setenv("AWS_CONFIG_FILE", str(empty / "config"))
    mp.setenv("AWS_SHARED_CREDENTIALS_FILE", str(empty / "credentials"))
    # ~/.aws/models, the SSO token cache and ~/.kosty/config.yaml live in HOME.
    mp.setenv("HOME", str(empty))
    mp.setenv("USERPROFILE", str(empty))
    # botocore resolved these from the real HOME when it was imported (test
    # collection, before any fixture): point them at the empty directory too.
    _point_botocore_caches(mp, empty)


def _point_botocore_caches(mp, home):
    """botocore's models path and SSO / credential caches, under *home*/.aws."""
    import botocore.credentials
    import botocore.loaders
    import botocore.tokens
    import botocore.utils
    aws = home / ".aws"
    mp.setattr(botocore.loaders.Loader, "CUSTOMER_DATA_PATH", str(aws / "models"))
    mp.setattr(botocore.credentials.SSOProvider, "_SSO_TOKEN_CACHE_DIR", str(aws / "sso" / "cache"))
    mp.setattr(botocore.tokens.SSOTokenProvider, "_SSO_TOKEN_CACHE_DIR", str(aws / "sso" / "cache"))
    # (JSONFileCache binds its default directory at class definition: callers pass
    # one explicitly, so nothing to patch there.)


def _empty_aws_dir(tmp_path_factory):
    empty = tmp_path_factory.getbasetemp() / "aws-empty"
    empty.mkdir(exist_ok=True)
    (empty / "config").touch()
    (empty / "credentials").touch()
    return empty


@pytest.fixture(autouse=True)
def _restore_plugin_blocker():
    """A test that makes a plugin fail its integrity check (lot 45) leaves it in
    the loader's refused list: a later direct import of that module failed."""
    from kosty.core import loader
    refused = {k: set(v) for k, v in loader._BLOCKER.refused.items()}
    verified = dict(loader._BLOCKER.verified)
    yield
    loader._BLOCKER.refused.clear()
    loader._BLOCKER.refused.update(refused)
    loader._BLOCKER.verified.clear()
    loader._BLOCKER.verified.update(verified)


@pytest.fixture(autouse=True, scope="session")
def _default_sigint():
    """pytest started as a background job of a script inherits an ignored SIGINT
    (kosty keeps it ignored, on purpose): the Ctrl-C tests need the default one,
    here and in the subprocesses they start (an ignored signal survives exec)."""
    import signal
    if signal.getsignal(signal.SIGINT) == signal.SIG_IGN:
        signal.signal(signal.SIGINT, signal.default_int_handler)
    yield


@pytest.fixture(autouse=True, scope="session")
def _isolate_aws_environment_for_the_session(tmp_path_factory):
    """Module- and session-scoped fixtures (the perf budget's full audit) run
    before the per-test isolation: isolate the whole session too."""
    with pytest.MonkeyPatch.context() as mp:
        _isolate(mp, _empty_aws_dir(tmp_path_factory))
        yield


@pytest.fixture(autouse=True)
def _isolate_aws_environment(monkeypatch, tmp_path_factory):
    """The developer's AWS environment must not leak into the offline suite.

    An exported AWS_PROFILE naming a profile absent from the AWS config made
    every boto3.Session() raise ProfileNotFound (639 failures). Profiles,
    config / credentials files, credentials, endpoints, extra models and HOME
    are neutralised again for each test (a test may have changed them); a test
    that needs them sets its own with monkeypatch.
    """
    _isolate(monkeypatch, _empty_aws_dir(tmp_path_factory))


_LOOPBACK_HOSTS = ('127.0.0.1', 'localhost', '::1', None, '')


def _loopback(host) -> bool:
    return host in _LOOPBACK_HOSTS or str(host).startswith('127.')


# Name lookups the guard refuses for a host other than the loopback (getnameinfo takes a socket
# address, the others a host).
_GUARDED_LOOKUPS = ('getaddrinfo', 'gethostbyname', 'gethostbyname_ex', 'gethostbyaddr', 'getnameinfo')


def install_network_guard(mp, attempts) -> None:
    """Refuse, with *mp* (a MonkeyPatch), every connection (socket.connect / connect_ex) and name
    lookup (getaddrinfo, gethostbyname(_ex), gethostbyaddr, getnameinfo) of a host other than the
    loopback, before the real call: OSError, recorded in *attempts*."""
    import socket

    def refuse(what, host):
        attempts.append(f'{what} {host}')
        error = OSError if what in ('connect', 'connect_ex') else socket.gaierror
        raise error(f'test network guard: {host} is not the loopback')
    for method in ('connect', 'connect_ex'):
        def guarded_connect(sock, address, _original=getattr(socket.socket, method), _method=method):
            if isinstance(address, tuple) and not _loopback(address[0]):
                refuse(_method, address[0])
            return _original(sock, address)
        mp.setattr(socket.socket, method, guarded_connect)
    for name in _GUARDED_LOOKUPS:
        def guarded_lookup(target, *args, _original=getattr(socket, name), _name=name, **kwargs):
            host = target[0] if _name == 'getnameinfo' and isinstance(target, tuple) else target
            if not _loopback(host):
                refuse(_name, host)
            return _original(target, *args, **kwargs)
        mp.setattr(socket, name, guarded_lookup)


@pytest.fixture(autouse=True)
def _fail_on_network_access():
    """The suite is offline: a connection or name lookup of a host other than the loopback is refused
    (OSError, as a network down) and fails the test, whatever the code under test did with the
    error (kosty contains it and goes on: a test reaching the real STS could pass). An external
    network guard (netguard) only logged such attempts; review of lot 188."""
    mp = pytest.MonkeyPatch()
    attempts = []
    install_network_guard(mp, attempts)
    yield attempts
    mp.undo()
    if attempts:
        pytest.fail(f'the test tried to reach the network: {sorted(set(attempts))[:5]}')


@pytest.fixture(autouse=True)
def _fail_on_silent_aws_gaps():
    """A hand-made session asked for a service the test did not provide, or a
    RecordingStubber outside StubbedAWS refused a call: the check contained
    the error, so the test passed while part of the check never ran."""
    from tests import aws_stubs
    aws_stubs.reset_guard()
    yield
    aws_stubs.assert_no_silent_aws_gaps()
