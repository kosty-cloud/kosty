"""On-demand pricing table for cost-finding plugins.

These are us-east-1 Linux on-demand prices as of 2025, used as a
conservative baseline when the AWS Pricing API is not available or
when we want a fast, offline estimate.

Plugins that need pricing for other regions or want live prices can
call the Pricing API directly — this table is intentionally simple.
The goal is a reasonable order-of-magnitude figure, not a billing
statement.

Sources:
  https://aws.amazon.com/ec2/pricing/on-demand/
  https://aws.amazon.com/rds/mysql/pricing/
"""

# EC2 Linux on-demand, us-east-1, $/hour
EC2_HOURLY: dict = {
    # General purpose — current gen
    't3.nano': 0.0052, 't3.micro': 0.0104, 't3.small': 0.0208,
    't3.medium': 0.0416, 't3.large': 0.0832, 't3.xlarge': 0.1664,
    't3.2xlarge': 0.3328,
    't3a.nano': 0.0047, 't3a.micro': 0.0094, 't3a.small': 0.0188,
    't3a.medium': 0.0376, 't3a.large': 0.0752, 't3a.xlarge': 0.1504,
    't3a.2xlarge': 0.3008,
    'm5.large': 0.096, 'm5.xlarge': 0.192, 'm5.2xlarge': 0.384,
    'm5.4xlarge': 0.768, 'm5.8xlarge': 1.536, 'm5.12xlarge': 2.304,
    'm5.16xlarge': 3.072, 'm5.24xlarge': 4.608,
    'm6i.large': 0.096, 'm6i.xlarge': 0.192, 'm6i.2xlarge': 0.384,
    'm6i.4xlarge': 0.768, 'm6i.8xlarge': 1.536, 'm6i.12xlarge': 2.304,
    'm6i.16xlarge': 3.072, 'm6i.24xlarge': 4.608, 'm6i.32xlarge': 6.144,
    'm7i.large': 0.1008, 'm7i.xlarge': 0.2016, 'm7i.2xlarge': 0.4032,
    'm7i.4xlarge': 0.8064, 'm7i.8xlarge': 1.6128,
    # Compute optimised
    'c5.large': 0.085, 'c5.xlarge': 0.17, 'c5.2xlarge': 0.34,
    'c5.4xlarge': 0.68, 'c5.9xlarge': 1.53, 'c5.18xlarge': 3.06,
    'c6i.large': 0.085, 'c6i.xlarge': 0.17, 'c6i.2xlarge': 0.34,
    'c6i.4xlarge': 0.68, 'c6i.8xlarge': 1.36, 'c6i.12xlarge': 2.04,
    'c6i.16xlarge': 2.72, 'c6i.24xlarge': 4.08, 'c6i.32xlarge': 5.44,
    # Memory optimised
    'r5.large': 0.126, 'r5.xlarge': 0.252, 'r5.2xlarge': 0.504,
    'r5.4xlarge': 1.008, 'r5.8xlarge': 2.016, 'r5.12xlarge': 3.024,
    'r5.16xlarge': 4.032, 'r5.24xlarge': 6.048,
    'r6i.large': 0.126, 'r6i.xlarge': 0.252, 'r6i.2xlarge': 0.504,
    'r6i.4xlarge': 1.008, 'r6i.8xlarge': 2.016, 'r6i.12xlarge': 3.024,
    'r6i.16xlarge': 4.032, 'r6i.24xlarge': 6.048, 'r6i.32xlarge': 8.064,
    # Burstable, previous generation and Graviton (one size per family is
    # enough: the family fallback scales it linearly).
    't2.nano': 0.0058, 't2.micro': 0.0116, 't2.small': 0.023, 't2.medium': 0.0464,
    't2.large': 0.0928, 't2.xlarge': 0.1856, 't2.2xlarge': 0.3712,
    't4g.nano': 0.0042, 't4g.micro': 0.0084, 't4g.small': 0.0168, 't4g.medium': 0.0336,
    't4g.large': 0.0672, 't4g.xlarge': 0.1344, 't4g.2xlarge': 0.2688,
    'm5a.large': 0.086, 'm6a.large': 0.0864, 'm7a.large': 0.11592, 'm6g.large': 0.077, 'm7g.large': 0.0816,
    'c5a.large': 0.077, 'c6a.large': 0.0765, 'c7a.large': 0.10264, 'c6g.large': 0.068, 'c7g.large': 0.0725,
    'c7i.large': 0.08925, 'r5a.large': 0.113, 'r6a.large': 0.1134, 'r7a.large': 0.15215,
    'r6g.large': 0.1008, 'r7g.large': 0.1071, 'r7i.large': 0.1323, 'm4.large': 0.10, 'c4.large': 0.10,
    'r4.large': 0.133,
}

# RDS MySQL Single-AZ on-demand, us-east-1, $/hour
RDS_HOURLY: dict = {
    'db.t3.micro': 0.017, 'db.t3.small': 0.034, 'db.t3.medium': 0.068,
    'db.t3.large': 0.136, 'db.t3.xlarge': 0.272, 'db.t3.2xlarge': 0.544,
    'db.t4g.micro': 0.016, 'db.t4g.small': 0.032, 'db.t4g.medium': 0.065,
    'db.t4g.large': 0.130, 'db.t4g.xlarge': 0.260, 'db.t4g.2xlarge': 0.520,
    'db.m5.large': 0.171, 'db.m5.xlarge': 0.342, 'db.m5.2xlarge': 0.684,
    'db.m5.4xlarge': 1.368, 'db.m5.8xlarge': 2.736, 'db.m5.12xlarge': 4.104,
    'db.m5.16xlarge': 5.472, 'db.m5.24xlarge': 8.208,
    'db.m6g.large': 0.162, 'db.m6g.xlarge': 0.325, 'db.m6g.2xlarge': 0.650,
    'db.m6g.4xlarge': 1.300, 'db.m6g.8xlarge': 2.600, 'db.m6g.12xlarge': 3.900,
    'db.m6g.16xlarge': 5.200,
    'db.r5.large': 0.240, 'db.r5.xlarge': 0.480, 'db.r5.2xlarge': 0.960,
    'db.r5.4xlarge': 1.920, 'db.r5.8xlarge': 3.840, 'db.r5.12xlarge': 5.760,
    'db.r5.16xlarge': 7.680, 'db.r5.24xlarge': 11.520,
    'db.r6g.large': 0.228, 'db.r6g.xlarge': 0.456, 'db.r6g.2xlarge': 0.912,
    'db.r6g.4xlarge': 1.824, 'db.r6g.8xlarge': 3.648, 'db.r6g.12xlarge': 5.472,
    'db.r6g.16xlarge': 7.296,
    'db.m6i.large': 0.171, 'db.m7g.large': 0.168, 'db.r6i.large': 0.25, 'db.r7g.large': 0.239,
    'db.t2.micro': 0.017, 'db.m4.large': 0.175, 'db.r4.large': 0.24,
}

HOURS_PER_MONTH = 730

# EBS storage, $/GB-month. Flat rate shared with the EBS checks
# (ebs/check_orphan_volumes.py), equal to gp2 in us-east-1; gp3 is lower,
# so estimates built on it are an upper bound.
EBS_GB_MONTHLY = 0.10


# Public IPv4 address (in use or not), $0.005/hour since February 2024.
PUBLIC_IPV4_MONTHLY = 3.65

_SIZE_ORDER = ('nano', 'micro', 'small', 'medium', 'large', 'xlarge')


def _family_monthly(table: dict, family: str, size: str, family_of) -> float:
    """Scale a known sibling of *family* to *size* (prices are linear in size)."""
    target = _size_units(size)
    siblings = [(t, p) for t, p in table.items() if family_of(t) == family]
    if target is not None:
        for known_type, known_price in siblings:
            known_units = _size_units(known_type.rsplit('.', 1)[1])
            if known_units:
                return round(known_price / known_units * target * HOURS_PER_MONTH, 2)
    elif siblings:
        # metal / unknown size: at least as expensive as the largest known size
        return round(max(p for _, p in siblings) * HOURS_PER_MONTH, 2)
    return 0.0


def smallest_size(family: str) -> str:
    """Smallest size of an EC2 instance family.

    Burstable families (t2, t3, t4g ...) start at nano, Graviton families
    (m6g, c7g, r7g ...) at medium, the x86 families (m5, c6i, r7a ...) at large.
    Used to avoid recommending a downsize that does not exist.
    """
    bare = str(family).split('.')[-1]
    if bare.startswith('t'):
        return 'nano'
    generation = bare.lstrip('abcdefghijklmnopqrstuvwxyz')
    return 'medium' if 'g' in generation else 'large'


def is_smallest_size(instance_type: str) -> bool:
    """True when no smaller size exists in the instance's family."""
    family, _, size = str(instance_type).rpartition('.')
    if size not in _SIZE_ORDER:
        return False
    return _SIZE_ORDER.index(size) <= _SIZE_ORDER.index(smallest_size(family))


def gp2_to_gp3_monthly_saving(size_gb: float) -> float:
    """Monthly saving of moving a gp2 volume to gp3 with the same baseline IOPS.

    gp2 gives 3 IOPS/GB (max 16000); gp3 includes 3000 IOPS and bills the rest,
    so above 1 TB matching the gp2 baseline costs extra. Size * $0.02
    overstated the saving on those volumes.
    """
    size_gb = size_gb or 0
    baseline_iops = min(3 * size_gb, 16000)
    gp2 = size_gb * EBS_GB_MONTHLY_BY_TYPE['gp2']
    gp3 = size_gb * EBS_GB_MONTHLY_BY_TYPE['gp3'] + max(baseline_iops - 3000, 0) * GP3_IOPS_MONTHLY
    return round(max(gp2 - gp3, 0), 2)


def ec2_monthly(instance_type: str) -> float:
    """Return the monthly on-demand cost for an EC2 instance type.

    Falls back to a rough estimate based on the instance family if the
    exact type isn't in the table — better than returning zero.
    """
    hourly = EC2_HOURLY.get(instance_type)
    if hourly:
        return round(hourly * HOURS_PER_MONTH, 2)

    # Family-based fallback: scale a known sibling by relative size. On-demand
    # prices are linear in size within a family (xlarge = 2x large, 4xlarge =
    # 8x large ...), so c5.24xlarge is no longer priced as a c5.large.
    parts = instance_type.split('.')
    if len(parts) == 2:
        return _family_monthly(EC2_HOURLY, parts[0], parts[1], lambda t: t.split('.')[0])
    return 0.0


_NAMED_SIZES = {'nano': 1 / 16, 'micro': 1 / 8, 'small': 1 / 4, 'medium': 1 / 2,
                'large': 1, 'xlarge': 2}


def _size_units(size: str):
    """Size in 'large' units (xlarge=2, 4xlarge=8), or None if unknown (metal...)."""
    if size in _NAMED_SIZES:
        return _NAMED_SIZES[size]
    if size.endswith('xlarge') and size[:-6].isdigit():
        return int(size[:-6]) * 2
    return None


# EBS $/GB-month by volume type (us-east-1 list prices). Provisioned IOPS and
# throughput on gp3/io1/io2 are billed on top and added by ebs_volume_monthly.
EBS_GB_MONTHLY_BY_TYPE = {
    'gp2': 0.10, 'gp3': 0.08, 'io1': 0.125, 'io2': 0.125,
    'st1': 0.045, 'sc1': 0.015, 'standard': 0.05,
}
EBS_PIOPS_MONTHLY = 0.065          # io1/io2 $/provisioned IOPS-month (first tier)
GP3_IOPS_MONTHLY = 0.005           # above the 3000 free baseline
GP3_THROUGHPUT_MONTHLY = 0.040     # $/MBps-month above the 125 MBps baseline
SNAPSHOT_GB_MONTHLY = 0.05
SNAPSHOT_ARCHIVE_GB_MONTHLY = 0.0125   # EBS Snapshots Archive tier


def ebs_monthly(size_gb: float) -> float:
    """Return the monthly storage cost of an EBS volume of size_gb."""
    return round(size_gb * EBS_GB_MONTHLY, 2)


def ebs_volume_monthly(volume: dict) -> float:
    """Monthly cost of an EBS volume from its describe_volumes entry.

    Uses the per-type storage price plus provisioned IOPS (io1/io2) or the
    IOPS/throughput above the gp3 baseline. Unknown types fall back to gp2.
    """
    vtype = volume.get('VolumeType', 'gp2')
    size = volume.get('Size', 0) or 0
    cost = size * EBS_GB_MONTHLY_BY_TYPE.get(vtype, EBS_GB_MONTHLY)
    iops = volume.get('Iops') or 0
    if vtype in ('io1', 'io2'):
        cost += iops * EBS_PIOPS_MONTHLY
    elif vtype == 'gp3':
        cost += max(iops - 3000, 0) * GP3_IOPS_MONTHLY
        cost += max((volume.get('Throughput') or 125) - 125, 0) * GP3_THROUGHPUT_MONTHLY
    return round(cost, 2)


def rds_monthly(instance_class: str) -> float:
    """Return the monthly on-demand cost for an RDS instance class (MySQL Single-AZ).

    Uses MySQL Single-AZ as the baseline. Multi-AZ is roughly 2x, but
    we report the single-AZ figure and let the user apply their own
    multiplier based on their actual deployment option.
    """
    hourly = RDS_HOURLY.get(instance_class)
    if hourly:
        return round(hourly * HOURS_PER_MONTH, 2)
    family, _, size = str(instance_class).rpartition('.')  # db.r6i.4xlarge -> db.r6i, 4xlarge
    if family:
        return _family_monthly(RDS_HOURLY, family, size, lambda t: t.rsplit('.', 1)[0])
    return 0.0
