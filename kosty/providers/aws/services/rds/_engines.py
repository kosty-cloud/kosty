"""Engines DescribeDBInstances returns that are not RDS databases."""

# Neptune and DocumentDB instances come back from the RDS API too (Neptune API
# reference, DescribeDBInstances: "can also return information for Amazon RDS
# instances and Amazon DocDB instances"): they are not RDS and are priced and
# configured differently.
_NOT_RDS = ('neptune', 'docdb')


def rds_only(instances):
    """The RDS database instances of a DescribeDBInstances listing."""
    for db in instances:
        if not str(db.get('Engine', '')).lower().startswith(_NOT_RDS):
            yield db


def multi_az_cluster_member(db) -> bool:
    """A DB instance of a Multi-AZ DB cluster (not Aurora): it cannot be
    modified or deleted alone, only rebooted ("All modifications must be done
    at the DB cluster level", RDS User Guide)."""
    return bool(db.get('DBClusterIdentifier')) and not str(db.get('Engine', '')).lower().startswith('aurora')


def cluster_members(instances) -> dict:
    """{cluster id: [members]} of the Multi-AZ DB clusters in a listing."""
    members = {}
    for db in instances:
        if multi_az_cluster_member(db):
            members.setdefault(db['DBClusterIdentifier'], []).append(db)
    return members


def cluster_arn(db) -> str:
    """The ARN of the DB cluster of member *db*."""
    return db['DBInstanceArn'].rsplit(':db:', 1)[0] + f":cluster:{db['DBClusterIdentifier']}"
