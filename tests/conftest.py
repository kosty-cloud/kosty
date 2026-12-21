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

import errno
import ipaddress
import os
import re
import subprocess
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


def _source_tree_message(root, added, started):
    """Why *added* (entries new under *root* since the session started at *started*, a time.time())
    fail the session, with each entry's age: the suite runs from a scratch directory, so an entry in
    the tree comes from a test writing there by absolute path, or from another process (lot 193)."""
    def age(name):
        try:
            info = os.stat(os.path.join(root, name))
        except OSError:
            return 'gone since'
        created = getattr(info, 'st_birthtime', info.st_mtime)
        return f'{created - started:.0f} s after the session started'
    listed = [f'{name} ({age(name)})' for name in added[:20]]
    return (f"new in the source tree {root} during the run: {listed}. The suite runs from a scratch "
            f"current directory (a test writing to its current directory fails on its own), so this was "
            f"written by a test by absolute path (it belongs in its tmp_path) or by another process "
            f"working in this tree at the same time (an editor, a build, another run: the gate runs in "
            f"the live repository). Rerun the suite with nothing else writing in the tree to tell.")


@pytest.fixture(autouse=True, scope="session")
def _source_tree_left_unchanged():
    """The suite must write nothing in the source tree: a test writing reports from the
    current directory (the source root under pytest) left an empty output/ there (audit 50).
    Every report a test writes belongs in its tmp_path (monkeypatch.chdir). Fails the
    session (an error at teardown) naming what appeared. An entry cannot be traced to the process
    that made it: the check stays strict, and its message says who else may have written it."""
    import time
    started = time.time()
    before = _source_tree_entries(_SOURCE_ROOT)
    yield
    added = sorted(_source_tree_entries(_SOURCE_ROOT) - before)
    assert not added, _source_tree_message(_SOURCE_ROOT, added, started)


@pytest.fixture(autouse=True, scope="session")
def _suite_current_directory(tmp_path_factory, _source_tree_left_unchanged):
    """The suite runs from an empty scratch directory, not the source root (lot 193): a test writing
    to its current directory left its file in the source tree (audit 50), where it could not be told
    from what another process wrote there. Only the suite knows this directory: what appears in it
    was written by the test that was running (_nothing_left_in_the_current_directory)."""
    cwd = str(tmp_path_factory.mktemp('cwd', numbered=False))
    previous = os.getcwd()
    os.chdir(cwd)
    try:
        yield cwd
    finally:
        os.chdir(previous)


@pytest.fixture(autouse=True)
def _nothing_left_in_the_current_directory(_suite_current_directory):
    """A test leaves nothing in the current directory: a report written there would land in the
    user's current directory or the source tree outside the suite. Fails the test by name."""
    before = set(os.listdir(_suite_current_directory))
    yield
    added = sorted(set(os.listdir(_suite_current_directory)) - before)
    if added:
        pytest.fail(f'the test wrote {added[:20]} in the current directory ({_suite_current_directory}, '
                    f'the scratch directory the suite runs from): a test writes in its tmp_path '
                    f'(monkeypatch.chdir(tmp_path))', pytrace=False)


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


def _loopback(host) -> bool:
    """*host* is the loopback: an address of 127.0.0.0/8 or ::1 (also IPv4-mapped, ::ffff:127.0.0.1),
    'localhost', or none (a passive lookup). Any other name is refused: '127.evil.example' passed a
    '127.' prefix test, then a real DNS lookup (lot 193)."""
    if isinstance(host, bytes):
        host = host.decode('ascii', 'replace')
    if host in (None, '', 'localhost'):
        return True
    try:
        address = ipaddress.ip_address(str(host))   # also scoped: '::1%lo0'
    except ValueError:
        return False
    mapped = getattr(address, 'ipv4_mapped', None)
    return address.is_loopback or (mapped is not None and mapped.is_loopback)


# Name lookups the guard refuses for a host other than the loopback (getnameinfo takes a socket
# address, the others a host).
_GUARDED_LOOKUPS = ('getaddrinfo', 'gethostbyname', 'gethostbyname_ex', 'gethostbyaddr', 'getnameinfo')


def install_network_guard(mp, attempts) -> None:
    """Refuse, with *mp* (a MonkeyPatch), every connection (socket.connect / connect_ex), datagram
    (sendto / sendmsg: UDP needs no connect) and name lookup (getaddrinfo, gethostbyname(_ex),
    gethostbyaddr, getnameinfo) of a host other than the loopback, before the real call: OSError,
    recorded in *attempts*."""
    import socket

    def refuse(what, host):
        attempts.append(f'{what} {host}')
        error = socket.gaierror if what in _GUARDED_LOOKUPS else OSError
        raise error(f'test network guard: {host} is not the loopback')
    for method in ('connect', 'connect_ex'):
        def guarded_connect(sock, address, _original=getattr(socket.socket, method), _method=method):
            if isinstance(address, tuple) and not _loopback(address[0]):
                refuse(_method, address[0])
            return _original(sock, address)
        mp.setattr(socket.socket, method, guarded_connect)
    for method in [m for m in ('sendto', 'sendmsg') if hasattr(socket.socket, m)]:
        # sendto(data, [flags,] address); sendmsg(buffers[, ancdata[, flags[, address]]]): the
        # address, when there is one, is the last argument (a connected socket's was guarded)
        def guarded_send(sock, *args, _original=getattr(socket.socket, method), _method=method):
            address = args[-1] if (_method == 'sendto' or len(args) == 4) and args else None
            if isinstance(address, tuple) and not _loopback(address[0]):
                refuse(_method, address[0])
            return _original(sock, *args)
        mp.setattr(socket.socket, method, guarded_send)
    for name in _GUARDED_LOOKUPS:
        def guarded_lookup(target, *args, _original=getattr(socket, name), _name=name, **kwargs):
            host = target[0] if _name == 'getnameinfo' and isinstance(target, tuple) else target
            if not _loopback(host):
                refuse(_name, host)
            return _original(target, *args, **kwargs)
        mp.setattr(socket, name, guarded_lookup)


# What the session-wide guard refused and no test phase has reported yet.
_NETWORK_ATTEMPTS = []
_NETWORK_GUARD = pytest.StashKey()


def pytest_configure(config):
    """The guard covers the whole session: module- and session-scoped fixtures (the perf budget's
    full audit) run before any function-scoped fixture, and CI runs without netguard (lot 193)."""
    mp = pytest.MonkeyPatch()
    install_network_guard(mp, _NETWORK_ATTEMPTS)
    config.stash[_NETWORK_GUARD] = mp


def pytest_unconfigure(config):
    mp = config.stash.get(_NETWORK_GUARD, None)
    if mp is not None:
        mp.undo()



def _report_network_attempts(phase):
    """Fail the current test phase (setup: fixtures of any scope; call; teardown) with the
    attempts made since the last report: the test whose phase ran them, whatever the code under
    test did with the error (kosty contains it and goes on: a test reaching the real STS could
    pass). An external network guard (netguard) only logged such attempts; review of lot 188."""
    if _NETWORK_ATTEMPTS:
        attempts = sorted(set(_NETWORK_ATTEMPTS))
        _NETWORK_ATTEMPTS.clear()
        pytest.fail(f'the test tried to reach the network ({phase}): {attempts[:5]}', pytrace=False)


@pytest.hookimpl(trylast=True)
def pytest_runtest_setup(item):
    _report_network_attempts('setup')


@pytest.hookimpl(trylast=True)
def pytest_runtest_call(item):
    _report_network_attempts('call')


@pytest.hookimpl(trylast=True)
def pytest_runtest_teardown(item, nextitem):
    _report_network_attempts('teardown')


# Attempts made while collecting (a test module's import): no test to blame.
_COLLECTION_ATTEMPTS = []


def pytest_collection_finish(session):
    _COLLECTION_ATTEMPTS.extend(_NETWORK_ATTEMPTS)
    _NETWORK_ATTEMPTS.clear()


def pytest_sessionfinish(session, exitstatus):
    """An attempt no test phase reported (collection, a phase that raised first): the session fails."""
    if _NETWORK_ATTEMPTS or _COLLECTION_ATTEMPTS:
        attempts = sorted(set(_NETWORK_ATTEMPTS + _COLLECTION_ATTEMPTS))
        _NETWORK_ATTEMPTS.clear()
        _COLLECTION_ATTEMPTS.clear()
        reporter = session.config.pluginmanager.get_plugin('terminalreporter')
        if reporter is not None:
            reporter.write_line(f'the suite tried to reach the network outside a test: {attempts[:5]}', red=True)
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


@pytest.fixture
def _fail_on_network_access():
    """What the session-wide guard refused during this test, not yet reported: a test checking the
    guard reads it and empties it (otherwise the phase fails)."""
    return _NETWORK_ATTEMPTS


# A fake AWS on the loopback that cannot be reached: botocore's message, or the connect error
# itself. Only the loopback: a real endpoint is never reached in the suite.
_LOOPBACK_UNREACHABLE = re.compile(
    r'Could not connect to the endpoint URL: "?https?://(127\.|localhost|\[?::1\]?|\[?::ffff:127\.)')
_ERRNO = re.compile(r'\[Errno (\d+)\]')


def _time_wait_count(tables=('/proc/net/tcp', '/proc/net/tcp6')):
    """TCP sockets in TIME_WAIT on this machine (each holds a local port for 30 s on macOS, 60 s on
    Linux), or 'unknown (why)'. Reads the socket table: /proc/net/tcp(6) on Linux, netstat elsewhere."""
    try:
        if os.path.exists(tables[0]):
            count = 0
            for table in tables:
                if os.path.exists(table):
                    with open(table, encoding='ascii') as handle:
                        next(handle, None)
                        count += sum(1 for line in handle if line.split()[3:4] == ['06'])   # 06: TIME_WAIT
            return count
        listing = subprocess.run(['netstat', '-an', '-p', 'tcp'], capture_output=True, text=True,
                                 timeout=30).stdout
        return sum('TIME_WAIT' in line for line in listing.splitlines())
    except (OSError, subprocess.SubprocessError, UnicodeError) as error:
        return f'unknown ({error})'


def _port_exhaustion_note(text):
    """A label for a failure that may come from ephemeral port exhaustion (audit 51: several suites
    at once ran out of loopback ports and kosty exited 5 at its first STS call), or None."""
    errors = {int(number) for number in _ERRNO.findall(text)}
    exhausted = errno.EADDRNOTAVAIL in errors or os.strerror(errno.EADDRNOTAVAIL) in text
    if not (exhausted or _LOOPBACK_UNREACHABLE.search(text)):
        return None
    named = ', '.join(f'{number} ({errno.errorcode.get(number, "?")})' for number in sorted(errors)) or 'none'
    return (f'TCP sockets in TIME_WAIT on this machine now: {_time_wait_count()}; errno in the failure: {named}.\n'
            f'A fake AWS on the loopback could not be reached: when that count nears the ephemeral port range '
            f'(16,384 ports on macOS), the machine ran out of ports (several suites or heavy runs at once), '
            f'not kosty. Rerun alone before concluding (lot 193).')


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    """Label (never skip nor retry) a failure that may come from loopback port exhaustion."""
    outcome = yield
    report = outcome.get_result()
    if report.failed:
        text = '\n'.join([report.longreprtext] + [content for _name, content in report.sections])
        note = _port_exhaustion_note(text)
        if note:
            report.sections.append(('loopback ports (lot 193)', note))


@pytest.fixture(autouse=True)
def _fail_on_silent_aws_gaps():
    """A hand-made session asked for a service the test did not provide, or a
    RecordingStubber outside StubbedAWS refused a call: the check contained
    the error, so the test passed while part of the check never ran."""
    from tests import aws_stubs
    aws_stubs.reset_guard()
    yield
    aws_stubs.assert_no_silent_aws_gaps()
