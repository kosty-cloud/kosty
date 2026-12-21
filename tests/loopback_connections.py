"""Keep the suite's loopback connections few (audit 51).

The suite runs kosty in subprocesses against fake AWS servers on 127.0.0.1. kosty builds one
botocore client per check (about 200 for `kosty audit` in one region), and every client has its
own connection pool: one TCP connection each, whose ephemeral port then stays in TIME_WAIT for
30 s on macOS (49152-65535: 16,384 ports for the whole machine). One suite made ~8,900 such
connections; four suites at once ran out of ports and kosty exited 5 ("Could not connect to the
endpoint URL: http://127.0.0.1...") at its first STS call.

SHARE_BOTOCORE_CONNECTIONS is appended to the sitecustomize.py of those subprocesses: every
botocore client of the process created with the same HTTP settings (timeouts, proxies, TLS
verification, pool size, socket options, client certificate) uses one URLLib3Session, hence one
keep-alive pool per endpoint, as boto3 users who share a session's clients get. Nothing above the
HTTP transport changes: kosty builds the same clients, sends the same requests and gets the same
answers and transport errors (refused connection, TLS failure, proxy page, timeout) through the
same botocore code, so every exit code a test checks still comes from the CLI path it names.
The patch is applied when botocore.endpoint is first imported (an import hook), so a subprocess
that never imports botocore is unchanged.
"""

SHARE_BOTOCORE_CONNECTIONS = '''
def _share_botocore_connections():
    import sys
    import threading
    from importlib.machinery import PathFinder

    def share(endpoint_module):
        creator = endpoint_module.EndpointCreator
        original = creator.create_endpoint
        sessions, lock = {}, threading.Lock()

        def shared_session(**settings):
            key = repr(sorted(settings.items()))
            with lock:
                if key not in sessions:
                    sessions[key] = endpoint_module.URLLib3Session(**settings)
                return sessions[key]

        def create_endpoint(self, *args, **kwargs):
            kwargs.setdefault('http_session_cls', shared_session)
            return original(self, *args, **kwargs)
        creator.create_endpoint = create_endpoint

    class Hook:
        @staticmethod
        def find_spec(name, path=None, target=None):
            if name != 'botocore.endpoint':
                return None
            sys.meta_path.remove(Hook)
            spec = PathFinder.find_spec(name, path)
            if spec is None or spec.loader is None:
                return spec
            exec_module = spec.loader.exec_module

            def exec_and_share(module):
                exec_module(module)
                share(module)
            spec.loader.exec_module = exec_and_share
            return spec
    if 'botocore.endpoint' in sys.modules:
        share(sys.modules['botocore.endpoint'])
    else:
        sys.meta_path.insert(0, Hook)


_share_botocore_connections()
'''
