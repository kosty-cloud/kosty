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
