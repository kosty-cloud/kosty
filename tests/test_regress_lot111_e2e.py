"""End-to-end interrupts (lot 111): the real `kosty` entry point in a
subprocess against a local fake AWS whose calls hang. Mutations of the signal
plumbing (kosty.cli.main, kosty.core.interrupts) that unit tests miss make
these runs hang until the AWS read timeout."""

import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STS = (b'<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult>'
       b'<Arn>arn:aws:iam::123456789012:user/x</Arn><UserId>AIDA</UserId><Account>123456789012</Account>'
       b'</GetCallerIdentityResult><ResponseMetadata><RequestId>1</RequestId></ResponseMetadata>'
       b'</GetCallerIdentityResponse>')
ACCOUNTS = json.dumps({"Accounts": [
    {"Id": "123456789012", "Arn": "arn:aws:organizations::123456789012:account/o-x/123456789012", "Name": "a",
     "Email": "a@example.com", "Status": "ACTIVE", "State": "ACTIVE"}], "NextToken": "page2"}).encode()


class _FakeAWS:
    """STS answers; the first ListAccounts (the access check) answers with a
    next page; every other call hangs (and sets `hanging`)."""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(256)
        self.port = self.sock.getsockname()[1]
        self.hanging = threading.Event()
        self.stop = threading.Event()
        self.list_calls = 0
        self.lock = threading.Lock()
        self.workers = []
        self.server = threading.Thread(target=self._serve, daemon=True)
        self.server.start()

    def _serve(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            worker = threading.Thread(target=self._conn, args=(conn,), daemon=True)
            self.workers.append(worker)
            worker.start()

    def _reply(self, conn, ctype, body):
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: " + ctype + b"\r\nContent-Length: %d\r\n\r\n" % len(body) + body)

    def _conn(self, conn):
        with conn:
            self._handle(conn)

    def _handle(self, conn):
        data = b""
        while not self.stop.is_set():
            try:
                chunk = conn.recv(65536)
            except OSError:
                return
            if not chunk:
                return
            data += chunk
            head, sep, body = data.partition(b"\r\n\r\n")
            if not sep:
                continue
            length = [int(line.split(b":")[1]) for line in head.split(b"\r\n") if line.lower().startswith(b"content-length:")]
            if length and len(body) < length[0]:
                continue
            if b"GetCallerIdentity" in data:
                self._reply(conn, b"text/xml", STS)
            elif b"ListAccounts" in data:
                with self.lock:
                    self.list_calls += 1
                    first = self.list_calls == 1
                if not first:
                    self.hanging.set()
                    self.stop.wait(120)
                    return
                self._reply(conn, b"application/x-amz-json-1.1", ACCOUNTS)
            else:
                self.hanging.set()
                self.stop.wait(120)
                return
            data = b""

    def close(self):
        self.stop.set()
        self.sock.close()
        self.server.join(5)
        for worker in self.workers:   # each closes its connection
            worker.join(5)


@pytest.mark.parametrize("args,sig,code", [
    (["ec2", "audit"], signal.SIGTERM, 143),
    (["audit"], signal.SIGINT, 1),
    (["ec2", "audit", "--organization"], signal.SIGTERM, 143),   # hangs while listing the accounts
    (["ai", "audit", "--organization"], signal.SIGINT, 1),
])
def test_interrupt_while_aws_hangs_stops_at_once(tmp_path, args, sig, code):
    fake = _FakeAWS()
    (tmp_path / "credentials").write_text("[default]\naws_access_key_id = AKIAFAKEFAKEFAKE\naws_secret_access_key = x\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")}
    env.update(HOME=str(tmp_path), AWS_CONFIG_FILE=str(tmp_path / "none"),
               AWS_SHARED_CREDENTIALS_FILE=str(tmp_path / "credentials"), AWS_DEFAULT_REGION="us-east-1",
               AWS_EC2_METADATA_DISABLED="true", AWS_MAX_ATTEMPTS="1",
               AWS_ENDPOINT_URL=f"http://127.0.0.1:{fake.port}", PYTHONPATH=ROOT)
    proc = subprocess.Popen([sys.executable, "-m", "kosty", *args, "--regions", "us-east-1"], cwd=str(tmp_path),
                            env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                            preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
    try:
        assert fake.hanging.wait(30), "the scan never reached a hanging AWS call"
        time.sleep(0.5)   # inside the call
        sent = time.monotonic()
        proc.send_signal(sig)
        try:
            _, err = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            pytest.fail(f"still running 10 s after {sig.name}")
        assert time.monotonic() - sent < 5
        assert proc.returncode == code, err.decode(errors="replace")[-2000:]
        assert b"Traceback" not in err and b"never retrieved" not in err
    finally:
        if proc.poll() is None:
            proc.kill()
        fake.close()
