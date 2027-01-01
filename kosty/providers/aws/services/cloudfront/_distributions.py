"""Shared helpers for the CloudFront checks.

CloudFront is a global service: these checks run once per scan (region_scope
'global') and report findings with region 'global'. `list_distributions` returns
its items nested under DistributionList.Items, so the plain iter_items helper
does not fit; iter_distributions walks the pages and yields each summary.
"""

from typing import Any, Dict, Iterator

from kosty.providers.aws.pagination import iter_pages

# CloudFront viewer minimum-protocol values that are TLS 1.2 or better. Anything
# else (SSLv3, TLSv1, TLSv1_2016, TLSv1.1_2016) is below the 1.2 baseline.
_STRONG_TLS_PREFIXES = ('TLSv1.2', 'TLSv1.3')


def iter_distributions(cf: Any) -> Iterator[Dict[str, Any]]:
    """Yield each CloudFront distribution summary across all pages."""
    for page in iter_pages(cf, 'list_distributions'):
        dist_list = page.get('DistributionList') or {}
        yield from dist_list.get('Items') or []


def is_weak_min_tls(minimum_protocol_version: str) -> bool:
    """True when the viewer minimum protocol version is below TLS 1.2."""
    return not str(minimum_protocol_version).startswith(_STRONG_TLS_PREFIXES)
