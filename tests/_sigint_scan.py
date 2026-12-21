"""Helper of test_regress_lot14_high: run a slow fake scan until SIGINT.

Usage: python tests/_sigint_scan.py <audit|org|service>

40 checks of 0.5 s on 2 workers take ~10 s; the test sends SIGINT after ~1 s
and expects the process to stop well before the scan would have finished.
Prints "started" on stderr once the scan is running.
"""

import asyncio
import os
import sys
import time
from unittest.mock import MagicMock

# The banners carry emoji: an ASCII PYTHONIOENCODING must not crash the helper
# (kosty's own entry point does the same).
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(errors='replace')
    except (AttributeError, ValueError):
        pass

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))

from kosty.core.engine import ScanEngine  # noqa: E402
from kosty.core.engine_scanner import EngineScanner  # noqa: E402
from kosty.core.models import FindingType  # noqa: E402
from kosty.core.registry import registry  # noqa: E402


def main(mode: str) -> None:
    scanner = EngineScanner(mode == 'org', ['us-east-1'], 2, session=MagicMock())
    registry._checks.clear()
    for n in range(40):
        @registry.register(check_id=f'sigint-{n}', service='Fake', provider='aws',
                           finding_type=FindingType.COST, description='slow')
        def slow(session, region, **kwargs):
            time.sleep(0.5)
            return []
    print("started", file=sys.stderr, flush=True)
    if mode == 'service':
        ScanEngine(max_workers=2).run_service(MagicMock(), ['us-east-1'], service='Fake')
    elif mode == 'audit':
        asyncio.run(scanner.run_comprehensive_scan())
    else:
        async def ok():
            return True

        async def accounts(session):
            return ['111111111111']

        async def session_for(session, account_id, caller):
            return MagicMock()

        async def caller(session):
            return '999999999999'

        scanner._validate_organization_access = ok
        scanner._list_org_accounts = accounts
        scanner._session_for = session_for
        scanner._caller_account = caller
        asyncio.run(scanner.run_comprehensive_scan())


if __name__ == '__main__':
    main(sys.argv[1])
