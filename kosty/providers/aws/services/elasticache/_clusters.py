"""Shared lookup for the ElastiCache checks (no check registered here)."""

from kosty.providers.aws.pagination import iter_items


def standalone_clusters(ec):
    """Cache clusters that do not belong to a replication group.

    Replication groups are checked through DescribeReplicationGroups; the
    nodes of a group would otherwise be reported twice.
    """
    return [c for c in iter_items(ec, 'describe_cache_clusters', 'CacheClusters')
            if not c.get('ReplicationGroupId')]
