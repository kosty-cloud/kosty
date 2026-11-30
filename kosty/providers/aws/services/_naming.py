"""Environment naming heuristics for the cost checks (no check registered here)."""

import re

_NON_PROD_WORDS = ('dev', 'develop', 'development', 'test', 'testing', 'qa', 'staging', 'stage', 'demo',
                   'sandbox', 'sbx', 'uat')


def looks_non_production(name: str) -> bool:
    """True when a name contains a non-production word as a whole token.

    'orders-dev', 'test_db' and 'Staging-API' match; 'prod-device-db' and
    'latest-orders' do not (a substring test matched 'dev' in 'device' and
    'test' in 'latest').
    """
    tokens = re.split(r'[^a-z0-9]+', str(name or '').lower())
    return any(token in _NON_PROD_WORDS for token in tokens)
