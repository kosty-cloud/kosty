"""Regression tests of lot 193 (audit 51, test infrastructure).

1. One suite opened ~8,900 loopback connections, mostly kosty subprocesses against the fake AWS
   servers (lot 136: 4,142 in 76 s): kosty builds a botocore client per check, each with its own
   connection pool, and the lot 132 fake AWS closed the connection after every answer (HTTP/1.0).
   macOS keeps the client port of each closed connection in TIME_WAIT for 30 s (16,384 ports for
   the machine): four suites at once ran out of ports and kosty exited 5 at its first STS call.
   The fake AWS keeps connections alive and the subprocesses' clients share one keep-alive pool
   per HTTP configuration (tests/loopback_connections.py): `kosty audit` in one region went from
   ~176 connections to a handful, through the same CLI path.
2. A failure saying "Could not connect to the endpoint URL: http://127.0.0.1..." (or
   EADDRNOTAVAIL) now carries the machine's TIME_WAIT count (a label: never skipped or retried).
3. The network guard of tests/conftest.py: (a) installed for the whole session (module- and
   session-scoped fixtures, such as the perf budget's full audit, ran before the per-test guard),
   still failing the test during which the attempt happened; (b) '127.evil.example' passed as the
   loopback (a real DNS lookup): addresses are parsed, names other than localhost refused; (c) UDP
   sendto / sendmsg to another host is refused; (d) '::ffff:127.0.0.1' is the loopback. The lot
   132 / 136 subprocess guards had the same '127.' prefix test.
4. The source-tree guard failed the session for an entry another process created in the tree
   during the run (the gate runs in the live repository). The suite now runs from a scratch
   current directory: a test writing to its current directory fails on its own, by name (only the
   suite knows that directory); the source-tree check stays strict and says that an entry there
   may come from another process, with its creation time.

Every network probe here goes through recorders standing for the real socket functions: no real
lookup or connection is made.
"""
import ipaddress
import os
import socket
import subprocess
import sys
import textwrap

import pytest

from tests import conftest
from tests.test_regress_lot136_core import _fake_aws, fake_aws, kosty  # noqa: F401 (fixtures)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def _counting(server):
    """Count the connections *server* (a socketserver) accepts."""
    accepted = []
    get_request = server.get_request

    def counted():
        request = get_request()
        accepted.append(request[1])
        return request
    server.get_request = counted
    return accepted


# An inner pytest session using tests/conftest.py. Its socket functions are recorders standing for
# the real ones before the guard is installed: a guard that let a host through would reach the
# recorder, never the network.
INNER_CONFTEST = '''
import atexit
import os
import socket
REACHED = []
atexit.register(lambda: print('REACHED', sorted(set(REACHED))))   # (its hooks are tests/conftest.py's)


def _recorder(name):
    def record(*args, **kwargs):
        REACHED.append((name, args[0] if name == 'getaddrinfo' else args[1]))
        raise OSError('recorder: no real network call')
    return record


socket.getaddrinfo = _recorder('getaddrinfo')
socket.socket.connect = _recorder('connect')

import tests.conftest as _kosty_conftest   # noqa: E402
globals().update({name: value for name, value in vars(_kosty_conftest).items() if not name.startswith('__')})
_kosty_conftest._SOURCE_ROOT = os.environ['INNER_SOURCE_ROOT']   # a scratch tree, not the real one
'''


def _inner_pytest(tmp_path, source, *args):
    inner = tmp_path / 'inner'
    inner.mkdir()
    (inner / 'pytest.ini').write_text('[pytest]\n', encoding='utf-8')
    (inner / 'conftest.py').write_text(INNER_CONFTEST, encoding='utf-8')
    (inner / 'test_inner.py').write_text(textwrap.dedent(source), encoding='utf-8')
    (tmp_path / 'src').mkdir()
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([ROOT] + [p for p in [os.environ.get('PYTHONPATH')] if p]),
               INNER_SOURCE_ROOT=str(tmp_path / 'src'))
    result = subprocess.run([sys.executable, '-m', 'pytest', '-q', '-rA', '-p', 'no:cacheprovider', '-c',
                             str(inner / 'pytest.ini'), str(inner), *args], cwd=str(inner), env=env,
                            capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=300)
    return result, result.stdout + result.stderr


# --------------------------------------------------------------------------
# 1. Few loopback connections per kosty run
# --------------------------------------------------------------------------

def test_a_full_audit_reuses_its_connections(kosty):
    """`kosty audit` in one region: ~200 clients, one connection each (176 accepted); now the
    clients share keep-alive connections. Same exit code, every call still answered."""
    server, url = _fake_aws(lambda service, region: 'ok')
    try:
        accepted = _counting(server)
        result = kosty(['audit'], endpoint=url, sts=url)
    finally:
        server.shutdown()
        server.server_close()
    assert result.returncode == 0, result.stderr[-2000:]
    assert 0 < len(accepted) <= 20, len(accepted)


def test_errors_still_reach_kosty_through_shared_connections(kosty):
    """Proxy pages and named 5xx on shared connections: the CLI still exits 5."""
    for mode in ('html:403', 'named:InternalServerException'):
        server, url = _fake_aws(lambda service, region, mode=mode: mode)
        try:
            accepted = _counting(server)
            result = kosty(['ec2', 'audit'], endpoint=url)
        finally:
            server.shutdown()
            server.server_close()
        assert result.returncode == 5, result.stderr[-2000:]
        assert 0 < len(accepted) <= 5, (mode, len(accepted))


def test_the_lot_132_fake_aws_keeps_connections_alive():
    """It answered HTTP/1.0: one connection per AWS call."""
    import http.client
    from tests.test_regress_lot132_core import _fake_aws as fake_aws_132
    server, url = fake_aws_132('ok')
    try:
        accepted = _counting(server)
        connection = http.client.HTTPConnection('127.0.0.1', server.server_address[1], timeout=30)
        try:
            for _ in range(3):
                connection.request('POST', '/', body='Action=DescribeRegions&Version=2016-11-15',
                                   headers={'Content-Type': 'application/x-www-form-urlencoded'})
                response = connection.getresponse()
                assert response.status == 200 and b'DescribeRegionsResponse' in response.read()
                assert not response.will_close
        finally:
            connection.close()
    finally:
        server.shutdown()
        server.server_close()
    assert len(accepted) == 1


def test_shared_pools_only_for_the_same_http_settings(tmp_path):
    """Clients with other timeouts / pool sizes keep their own session; a session's clients share
    one; the patch waits for botocore to be imported (a subprocess without botocore is unchanged)."""
    from tests.loopback_connections import SHARE_BOTOCORE_CONNECTIONS
    (tmp_path / 'sitecustomize.py').write_text(SHARE_BOTOCORE_CONNECTIONS, encoding='utf-8')
    probe = textwrap.dedent('''
        import sys
        assert 'botocore' not in sys.modules
        import boto3
        from botocore.config import Config
        session = boto3.Session(aws_access_key_id='AKIAFAKE', aws_secret_access_key='fake', region_name='us-east-1')
        ec2, iam = session.client('ec2'), session.client('iam')
        other = boto3.Session(aws_access_key_id='AKIAFAKE', aws_secret_access_key='fake',
                              region_name='eu-west-1').client('s3')
        slow = session.client('ec2', config=Config(read_timeout=7))
        small = session.client('ec2', config=Config(max_pool_connections=2))
        shared = ec2._endpoint.http_session
        print(iam._endpoint.http_session is shared, other._endpoint.http_session is shared,
              slow._endpoint.http_session is shared, small._endpoint.http_session is shared,
              slow._endpoint.http_session._timeout.read_timeout)
    ''')
    env = {k: v for k, v in os.environ.items() if not k.startswith('PYTHON')}
    env['PYTHONPATH'] = str(tmp_path)
    result = subprocess.run([sys.executable, '-c', probe], env=env, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == ['True', 'True', 'False', 'False', '7']


@pytest.mark.parametrize('module', ['test_regress_lot132_core', 'test_regress_lot136_core'])
def test_subprocess_guards_parse_the_loopback(module):
    """'127.evil.example' passed the subprocess guards as the loopback (a real DNS lookup)."""
    import importlib
    guard = importlib.import_module(f'tests.{module}').GUARD
    start = guard.index('def _local(host):')
    namespace = {'ipaddress': ipaddress}
    exec(guard[start:guard.index('\ndef ', start + 1)], namespace)
    local = namespace['_local']
    for host in ('127.0.0.1', '127.0.0.2', 'localhost', '::1', '::ffff:127.0.0.1', None, ''):
        assert local(host), host
    for host in ('127.evil.example', '127.0.0.1.nip.io', 'sts.amazonaws.com', '10.0.0.1', '::ffff:10.0.0.1',
                 '0.0.0.0'):
        assert not local(host), host
    assert 'SHARE_BOTOCORE_CONNECTIONS' not in guard and '_share_botocore_connections()' in guard


# --------------------------------------------------------------------------
# 2. A loopback connection failure says how many ports are in TIME_WAIT
# --------------------------------------------------------------------------

@pytest.mark.parametrize('text', [
    'AWS STS could not be reached (EndpointConnectionError: Could not connect to the endpoint URL: '
    '"http://127.0.0.1:50123/"); retry later.',
    'Could not connect to the endpoint URL: http://127.0.0.1:9/',
    f'OSError: [Errno {__import__("errno").EADDRNOTAVAIL}] {os.strerror(__import__("errno").EADDRNOTAVAIL)}',
    f'NewConnectionError: [Errno {__import__("errno").EADDRNOTAVAIL}] (message translated)',
    f'socket error: {os.strerror(__import__("errno").EADDRNOTAVAIL)}',
])
def test_port_exhaustion_note(monkeypatch, text):
    import errno
    monkeypatch.setattr(conftest, '_time_wait_count', lambda: 15873)
    note = conftest._port_exhaustion_note(text)
    assert note and 'TIME_WAIT' in note and '15873' in note
    if 'Errno' in text:
        assert errno.errorcode[errno.EADDRNOTAVAIL] in note


@pytest.mark.parametrize('text', ['assert 1 == 0', 'Could not connect to the endpoint URL: "https://sts.amazonaws.com/"',
                                  'AWS STS could not be reached (ReadTimeoutError)'])
def test_no_port_note_for_other_failures(monkeypatch, text):
    monkeypatch.setattr(conftest, '_time_wait_count', lambda: 1)
    assert conftest._port_exhaustion_note(text) is None


def test_time_wait_count_reads_the_socket_table(monkeypatch):
    """netstat (macOS, Windows) or /proc/net/tcp (Linux): an integer, or why not."""
    count = conftest._time_wait_count()
    assert isinstance(count, int) and count >= 0 or str(count).startswith('unknown')

    monkeypatch.setattr(conftest.os.path, 'exists', lambda path: False)
    listing = ('tcp4  0  0  127.0.0.1.50123  127.0.0.1.8080  TIME_WAIT\n'
               'tcp4  0  0  127.0.0.1.50124  127.0.0.1.8080  ESTABLISHED\n'
               'tcp6  0  0  ::1.50125  ::1.8080  TIME_WAIT\n')
    monkeypatch.setattr(conftest.subprocess, 'run', lambda *a, **k: subprocess.CompletedProcess(a, 0, listing, ''))
    assert conftest._time_wait_count() == 2

    def broken(*args, **kwargs):
        raise OSError('no netstat')
    monkeypatch.setattr(conftest.subprocess, 'run', broken)
    assert conftest._time_wait_count() == 'unknown (no netstat)'


def test_time_wait_count_on_linux(tmp_path):
    """/proc/net/tcp and tcp6: the 4th column is the state, 06 TIME_WAIT."""
    header = '  sl  local_address rem_address   st tx_queue rx_queue\n'
    (tmp_path / 'tcp').write_text(header + '   0: 0100007F:C350 0100007F:1F90 06 0\n'
                                           '   1: 0100007F:C351 0100007F:1F90 01 0\n'
                                           '   2: 0100007F:C352 0100007F:1F90 06 0\n', encoding='ascii')
    (tmp_path / 'tcp6').write_text(header + '   0: 00000000000000000000000001000000:C350 x 06 0\n', encoding='ascii')
    assert conftest._time_wait_count((str(tmp_path / 'tcp'), str(tmp_path / 'tcp6'))) == 3
    assert conftest._time_wait_count((str(tmp_path / 'tcp'), str(tmp_path / 'none'))) == 2


def test_the_failure_report_carries_the_note_only(tmp_path):
    """A failing test with the connection error gets the section; another failure does not; the
    outcomes are unchanged (nothing skipped, nothing retried)."""
    result, output = _inner_pytest(tmp_path, '''
        def test_unreachable_fake_aws():
            raise AssertionError('Could not connect to the endpoint URL: "http://127.0.0.1:9/"')

        def test_other_failure():
            raise AssertionError('another failure')

        def test_passes():
            print('Could not connect to the endpoint URL: "http://127.0.0.1:9/" (then it did)')
    ''')
    assert result.returncode == 1, output
    assert '2 failed, 1 passed' in output and '(then it did)' in output
    assert output.count('loopback ports (lot 193)') == 1, output
    section = output.split('loopback ports (lot 193)')[1]
    assert 'TIME_WAIT' in section and section.index('TIME_WAIT') < section.index('test_other_failure')


# --------------------------------------------------------------------------
# 3. The network guard
# --------------------------------------------------------------------------

@pytest.mark.parametrize('host', ['127.0.0.1', '127.1.2.3', '::1', '::ffff:127.0.0.1', 'localhost', None, '',
                                  b'127.0.0.1', '::1%lo0'])
def test_loopback_hosts(host):
    assert conftest._loopback(host)


@pytest.mark.parametrize('host', ['127.evil.example', '127.0.0.1.nip.io', '127.', 'example.com', '192.0.2.1',
                                  '::ffff:192.0.2.1', '0.0.0.0', '::', b'example.com', 'localhost.example.com'])
def test_other_hosts(host):
    assert not conftest._loopback(host)


@pytest.fixture
def recorders():
    """Recorders in place of the real socket functions, then the guard over them."""
    mp = pytest.MonkeyPatch()
    calls, attempts = [], []
    try:
        for name in conftest._GUARDED_LOOKUPS:
            mp.setattr(socket, name, lambda *a, _name=name, **k: calls.append((_name, a[0])))
        for name in ('connect', 'connect_ex'):
            mp.setattr(socket.socket, name, lambda sock, address, _name=name: calls.append((_name, address[0])))
        for name in ('sendto', 'sendmsg'):
            mp.setattr(socket.socket, name, lambda sock, *a, _name=name: calls.append(
                (_name, a[-1][0] if isinstance(a[-1], tuple) else None)))
        conftest.install_network_guard(mp, attempts)
        yield calls, attempts
    finally:
        mp.undo()


def test_names_starting_with_127_are_refused(recorders):
    calls, attempts = recorders
    for host in ('127.evil.example', '127.0.0.1.nip.io'):
        with pytest.raises(OSError):
            socket.getaddrinfo(host, 443)
        with pytest.raises(OSError):
            socket.gethostbyname(host)
    sock = socket.socket()
    try:
        with pytest.raises(OSError):
            sock.connect(('127.evil.example', 443))
    finally:
        sock.close()
    assert calls == []
    assert attempts == ['getaddrinfo 127.evil.example', 'gethostbyname 127.evil.example',
                        'getaddrinfo 127.0.0.1.nip.io', 'gethostbyname 127.0.0.1.nip.io', 'connect 127.evil.example']


def test_ipv4_mapped_loopback_is_allowed(recorders):
    calls, attempts = recorders
    sock = socket.socket(socket.AF_INET6)
    try:
        sock.connect(('::ffff:127.0.0.1', 9, 0, 0))
        sock.connect_ex(('::1', 9, 0, 0))
        with pytest.raises(OSError):
            sock.connect(('::ffff:192.0.2.1', 9, 0, 0))
    finally:
        sock.close()
    socket.getaddrinfo('::ffff:127.0.0.1', 9)
    assert calls == [('connect', '::ffff:127.0.0.1'), ('connect_ex', '::1'), ('getaddrinfo', '::ffff:127.0.0.1')]
    assert attempts == ['connect ::ffff:192.0.2.1']


def test_udp_datagrams_to_other_hosts_are_refused(recorders):
    calls, attempts = recorders
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        with pytest.raises(OSError):
            sock.sendto(b'x', ('192.0.2.1', 53))
        with pytest.raises(OSError):
            sock.sendto(b'x', 0, ('192.0.2.2', 53))
        with pytest.raises(OSError):
            sock.sendmsg([b'x'], [], 0, ('192.0.2.3', 53))
        sock.sendto(b'x', ('127.0.0.1', 9))
        sock.sendmsg([b'x'], [], 0, ('127.0.0.1', 9))
    finally:
        sock.close()
    assert calls == [('sendto', '127.0.0.1'), ('sendmsg', '127.0.0.1')]
    assert attempts == ['sendto 192.0.2.1', 'sendto 192.0.2.2', 'sendmsg 192.0.2.3']


def test_sendmsg_without_an_address_is_left_alone(recorders):
    """A connected socket's sendto / sendmsg names no address: its connect was guarded."""
    calls, attempts = recorders
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.sendmsg([b'x'])
        sock.sendmsg([b'x'], [])
    finally:
        sock.close()
    assert [c[0] for c in calls] == ['sendmsg', 'sendmsg'] and attempts == []


def test_the_guard_covers_every_fixture_scope(tmp_path):
    """A module-scoped fixture ran before the per-test guard (the perf budget's full audit): its
    lookup reached the real function. Now refused, and the test that set it up fails; the attempt
    in a module fixture's teardown fails the test whose teardown ran it (the module's last)."""
    result, output = _inner_pytest(tmp_path, '''
        import socket
        import pytest


        @pytest.fixture(scope='module')
        def reaches_out():
            try:
                socket.getaddrinfo('setup.example', 443)
            except OSError:
                pass   # kosty contains such errors: the test would pass
            yield
            try:
                socket.getaddrinfo('teardown.example', 443)
            except OSError:
                pass


        @pytest.fixture(scope='session')
        def session_wide():
            sock = socket.socket()
            try:
                sock.connect(('192.0.2.9', 443))
            except OSError:
                pass
            finally:
                sock.close()


        def test_first_user(reaches_out):
            pass


        def test_second_user(reaches_out):
            pass


        def test_session_fixture_user(session_wide):
            pass


        def test_body():
            try:
                socket.gethostbyname('call.example')
            except OSError:
                pass


        def test_clean():
            pass
    ''')
    assert 'REACHED []' in output, output   # refused before the (recorder standing for the) real call
    assert 'FAILED test_inner.py::test_body' in output and 'gethostbyname call.example' in output
    assert 'ERROR at setup of test_first_user' in output and 'getaddrinfo setup.example' in output, output
    assert 'PASSED test_inner.py::test_second_user' in output
    assert 'ERROR at setup of test_session_fixture_user' in output and 'connect 192.0.2.9' in output
    # the module fixture ends with the module: in the teardown of its last test
    assert 'PASSED test_inner.py::test_clean' in output
    assert 'ERROR at teardown of test_clean' in output and 'getaddrinfo teardown.example' in output
    assert result.returncode == 1


def test_an_attempt_outside_any_test_fails_the_session(tmp_path):
    """A test module reaching out when imported (collection): no test to blame, the session fails."""
    result, output = _inner_pytest(tmp_path, '''
        import socket
        try:
            socket.getaddrinfo('import.example', 443)
        except OSError:
            pass


        def test_clean():
            pass
    ''')
    assert 'REACHED []' in output and '1 passed' in output, output
    assert "outside a test: ['getaddrinfo import.example']" in output
    assert result.returncode == 1


def test_the_fixture_still_hands_the_test_its_attempts(_fail_on_network_access):
    """test_regress_lot188_security's test reads and empties what the guard recorded."""
    sock = socket.socket()
    try:
        with pytest.raises(OSError):
            sock.connect(('192.0.2.1', 443))
    finally:
        sock.close()
    assert _fail_on_network_access == ['connect 192.0.2.1']
    _fail_on_network_access.clear()


# --------------------------------------------------------------------------
# 4. The source tree
# --------------------------------------------------------------------------

def test_the_suite_runs_from_a_scratch_directory():
    cwd = os.path.realpath(os.getcwd())
    root = os.path.realpath(ROOT)
    assert cwd != root and not cwd.startswith(root + os.sep)


def test_a_test_writing_to_its_current_directory_fails_by_name(tmp_path):
    result, output = _inner_pytest(tmp_path, '''
        import os


        def test_writes_a_report():
            os.makedirs('output')
            with open(os.path.join('output', 'kosty_x.json'), 'w') as handle:
                handle.write('{}')


        def test_after():
            assert not os.path.exists('kosty_y.json')


        def test_in_tmp_path(tmp_path, monkeypatch):
            monkeypatch.chdir(tmp_path)
            with open('kosty_z.json', 'w') as handle:
                handle.write('{}')
    ''')
    assert 'ERROR at teardown of test_writes_a_report' in output, output
    assert "['output']" in output
    assert 'PASSED test_inner.py::test_after' in output and 'PASSED test_inner.py::test_in_tmp_path' in output
    assert result.returncode == 1
    assert not os.path.exists(os.path.join(ROOT, 'output', 'kosty_x.json'))


def test_an_entry_new_in_the_source_tree_fails_the_session(tmp_path):
    """The session check stays strict: an entry written in the tree by absolute path (or by another
    process) fails the session, its message naming the other possible writers."""
    result, output = _inner_pytest(tmp_path, '''
        import os


        def test_writes_next_to_the_sources():
            with open(os.path.join(os.environ['INNER_SOURCE_ROOT'], 'report.json'), 'w') as handle:
                handle.write('{}')
    ''')
    assert 'ERROR at teardown of test_writes_next_to_the_sources' in output, output
    assert "report.json (" in output and 'another process' in output
    assert result.returncode == 1


def test_the_source_tree_message_names_the_other_possible_writers(tmp_path):
    (tmp_path / 'shuffle4').mkdir()
    message = conftest._source_tree_message(str(tmp_path), ['shuffle4'], started=0.0)
    assert 'shuffle4' in message and 'another process' in message and 'after the session started' in message
