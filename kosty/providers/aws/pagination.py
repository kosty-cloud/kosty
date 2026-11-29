"""Pagination helpers for check plugins.

Most boto3 list/describe calls return one page only (25, 50, 100 items...).
A check that reads only ``client.describe_x()`` silently ignores every resource
after the first page, so checks iterate through these helpers instead.
"""

from typing import Any, Dict, Iterator, Optional


def iter_pages(client: Any, operation: str, token_out: Optional[str] = None,
               token_in: Optional[str] = None, **kwargs) -> Iterator[Dict[str, Any]]:
    """Yield every response page of ``client.<operation>(**kwargs)``.

    Uses the botocore paginator when the operation has one. Otherwise it follows
    the continuation token by hand: ``token_out`` is the response key holding
    the next token (default ``NextToken``) and ``token_in`` the request
    parameter that takes it (default: same name as ``token_out``).
    """
    # `is True`: botocore returns a real bool; a test double (MagicMock)
    # returns a truthy mock and is served by the plain call below instead.
    if token_out is None and client.can_paginate(operation) is True:
        yield from client.get_paginator(operation).paginate(**kwargs)
        return
    token_out = token_out or 'NextToken'
    token_in = token_in or token_out
    method = getattr(client, operation)
    params = dict(kwargs)
    seen = set()
    while True:
        page = method(**params)
        yield page
        token = page.get(token_out)
        if not token or token in seen:
            return
        seen.add(token)
        params[token_in] = token


def iter_items(client: Any, operation: str, result_key: str, **kwargs) -> Iterator[Any]:
    """Yield every item under *result_key* across all pages of *operation*."""
    for page in iter_pages(client, operation, **kwargs):
        yield from page.get(result_key) or []


def iter_instances(ec2: Any, **kwargs) -> Iterator[Dict[str, Any]]:
    """Yield every EC2 instance of ``describe_instances`` across all pages."""
    for page in iter_pages(ec2, 'describe_instances', **kwargs):
        for reservation in page.get('Reservations', []) or []:
            yield from reservation.get('Instances', []) or []
