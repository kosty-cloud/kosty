"""Docker smoke test: run `kosty ec2 audit` offline with its checks.

Without network, STS cannot be reached and kosty stops before loading a check
(exit 5). This script answers GetCallerIdentity from a fake STS on 127.0.0.1,
so the plugins load and the checks run; every other AWS endpoint stays
unreachable (`docker run --network none`): exit 5, "N check(s) could not
complete". The CI runs it inside the image (tests.yml, docker-publish.yml):

    docker run --rm --network none -e AWS_ACCESS_KEY_ID=AKIAFAKEFAKEFAKE -e AWS_SECRET_ACCESS_KEY=fake \
      -e AWS_MAX_ATTEMPTS=1 -e AWS_EC2_METADATA_DISABLED=true \
      -v "$PWD/scripts/smoke_image_checks.py:/tmp/smoke.py:ro" --entrypoint python3 IMAGE /tmp/smoke.py

It never answers anything but STS: run it without network (or with every
other endpoint pointed at a closed local port).
"""

import os
import runpy
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

IDENTITY = (b'<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult>'
            b'<Arn>arn:aws:iam::123456789012:user/ci</Arn><UserId>AIDACI</UserId><Account>123456789012</Account>'
            b'</GetCallerIdentityResult><ResponseMetadata><RequestId>r</RequestId></ResponseMetadata>'
            b'</GetCallerIdentityResponse>')


class FakeSTS(BaseHTTPRequestHandler):
    """Answers every request with the GetCallerIdentity of account 123456789012."""

    def log_message(self, *args):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers.get('Content-Length') or 0))
        self.send_response(200)
        self.send_header('Content-Type', 'text/xml')
        self.send_header('Content-Length', str(len(IDENTITY)))
        self.end_headers()
        self.wfile.write(IDENTITY)


def main() -> None:
    server = ThreadingHTTPServer(('127.0.0.1', 0), FakeSTS)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    os.environ['AWS_ENDPOINT_URL_STS'] = f"http://127.0.0.1:{server.server_address[1]}"
    sys.argv = ['kosty', 'ec2', 'audit', '--regions', 'us-east-1']
    runpy.run_module('kosty.cli', run_name='__main__')   # exits with kosty's code


if __name__ == '__main__':
    main()
