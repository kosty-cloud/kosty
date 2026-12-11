"""On-demand pricing table for cost-finding plugins.

These are us-east-1 Linux on-demand prices as of 2025, used as a
conservative baseline when the AWS Pricing API is not available or
when we want a fast, offline estimate.

Every saving kosty reports is priced at us-east-1 On-Demand list prices
in USD, whatever the resource's region (models.PRICING_BASIS, printed
with the savings and written in every JSON report): plugins price at
those too, not at another region's or live prices. The goal is a reasonable order-of-magnitude figure, not a billing
statement.

Sources:
  https://aws.amazon.com/ec2/pricing/on-demand/
  https://aws.amazon.com/rds/mysql/pricing/
  https://aws.amazon.com/rds/postgresql/pricing/
  https://aws.amazon.com/ebs/pricing/
  AWS Price List bulk files (us-east-1): AmazonEC2, AmazonRDS
"""

import re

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
    # Instance-storage, network-optimised, high-frequency, Graviton 4, flex
    'm5d.large': 0.113, 'c5d.large': 0.096, 'r5d.large': 0.144, 'c5n.large': 0.108,
    'm5n.large': 0.119, 'r5n.large': 0.149, 'm6id.large': 0.11865, 'r6id.large': 0.1512,
    'm6gd.large': 0.0904, 'c6gd.large': 0.0768, 'r6gd.large': 0.1152, 'c6gn.large': 0.0864,
    'i3.large': 0.156, 'i4i.large': 0.172, 'z1d.large': 0.186,
    'm8g.large': 0.08976, 'c8g.large': 0.07976, 'r8g.large': 0.11782,
    'm7i-flex.large': 0.09576, 'c7i-flex.large': 0.08479,
    # Accelerated (GPU / Inferentia / Trainium): prices are not linear in size,
    # so every size is listed and an unlisted one stays unpriced.
    'g4dn.xlarge': 0.526, 'g4dn.2xlarge': 0.752, 'g4dn.4xlarge': 1.204, 'g4dn.8xlarge': 2.176,
    'g4dn.12xlarge': 3.912, 'g4dn.16xlarge': 4.352,
    'g5.xlarge': 1.006, 'g5.2xlarge': 1.212, 'g5.4xlarge': 1.624, 'g5.8xlarge': 2.448,
    'g5.12xlarge': 5.672, 'g5.16xlarge': 4.096, 'g5.24xlarge': 8.144, 'g5.48xlarge': 16.288,
    'p3.2xlarge': 3.06, 'p3.8xlarge': 12.24, 'p3.16xlarge': 24.48,
    'inf2.xlarge': 0.7582, 'inf2.8xlarge': 1.9679, 'inf2.24xlarge': 6.4906, 'inf2.48xlarge': 12.9813,
    'trn1.2xlarge': 1.34375, 'trn1.32xlarge': 21.50,
}

# GPU, Inferentia, Trainium, FPGA, video transcoding families.
_ACCELERATED_FAMILY = re.compile(r'^(g|gr|p|f|inf|trn|dl|vt)\d')


def is_accelerated(instance_type: str) -> bool:
    """True for accelerated instance families (g4dn, p5, inf2, trn1, f1, dl1, vt1 ...)."""
    return bool(_ACCELERATED_FAMILY.match(str(instance_type).split('.')[0]))

# RDS for MySQL Single-AZ on-demand, us-east-1, $/hour (the baseline of the engines without
# their own prices: RDS_POSTGRES_HOURLY, RDS_DB2_AE_HOURLY, RDS_ORACLE_BYOL_HOURLY,
# RDS_ORACLE_SE2_LI_HOURLY, RDS_SQLSERVER_HOURLY have the others')
RDS_HOURLY: dict = {
    'db.t3.micro': 0.017, 'db.t3.small': 0.034, 'db.t3.medium': 0.068,
    'db.t3.large': 0.136, 'db.t3.xlarge': 0.272, 'db.t3.2xlarge': 0.544,
    'db.t4g.micro': 0.016, 'db.t4g.small': 0.032, 'db.t4g.medium': 0.065,
    'db.t4g.large': 0.129, 'db.t4g.xlarge': 0.258, 'db.t4g.2xlarge': 0.517,
    'db.m5.large': 0.171, 'db.m5.xlarge': 0.342, 'db.m5.2xlarge': 0.684,
    'db.m5.4xlarge': 1.368, 'db.m5.8xlarge': 2.74, 'db.m5.12xlarge': 4.104,
    'db.m5.16xlarge': 5.47, 'db.m5.24xlarge': 8.208,
    'db.m6g.large': 0.152, 'db.m6g.xlarge': 0.304, 'db.m6g.2xlarge': 0.608,
    'db.m6g.4xlarge': 1.216, 'db.m6g.8xlarge': 2.432, 'db.m6g.12xlarge': 3.648,
    'db.m6g.16xlarge': 4.864,
    'db.r5.large': 0.240, 'db.r5.xlarge': 0.480, 'db.r5.2xlarge': 0.960,
    'db.r5.4xlarge': 1.920, 'db.r5.8xlarge': 3.840, 'db.r5.12xlarge': 5.760,
    'db.r5.16xlarge': 7.680, 'db.r5.24xlarge': 11.520,
    'db.r6g.large': 0.215, 'db.r6g.xlarge': 0.43, 'db.r6g.2xlarge': 0.859,
    'db.r6g.4xlarge': 1.718, 'db.r6g.8xlarge': 3.437, 'db.r6g.12xlarge': 5.155,
    'db.r6g.16xlarge': 6.874,
    'db.m6i.large': 0.171, 'db.m7g.large': 0.168, 'db.r6i.large': 0.24, 'db.r7g.large': 0.239,
    'db.t2.micro': 0.017, 'db.m4.large': 0.175, 'db.r4.large': 0.24,
    # storage-optimized families (db.m5d, db.r6gd ...), also those of Multi-AZ DB
    # clusters (price list 2026-12-01)
    'db.m5d.12xlarge': 5.028, 'db.m5d.16xlarge': 6.705, 'db.m5d.24xlarge': 10.057, 'db.m5d.2xlarge': 0.838,
    'db.m5d.4xlarge': 1.676, 'db.m5d.8xlarge': 3.352, 'db.m5d.large': 0.21, 'db.m5d.xlarge': 0.419,
    'db.m6gd.12xlarge': 4.48, 'db.m6gd.16xlarge': 5.973, 'db.m6gd.2xlarge': 0.747, 'db.m6gd.4xlarge': 1.493,
    'db.m6gd.8xlarge': 2.987, 'db.m6gd.large': 0.187, 'db.m6gd.xlarge': 0.373, 'db.m6id.12xlarge': 5.381,
    'db.m6id.16xlarge': 7.174, 'db.m6id.24xlarge': 10.761, 'db.m6id.2xlarge': 0.897, 'db.m6id.32xlarge': 14.349,
    'db.m6id.4xlarge': 1.794, 'db.m6id.8xlarge': 3.587, 'db.m6id.large': 0.224, 'db.m6id.xlarge': 0.448,
    'db.m6idn.12xlarge': 7.08, 'db.m6idn.16xlarge': 9.44, 'db.m6idn.24xlarge': 14.16, 'db.m6idn.2xlarge': 1.18,
    'db.m6idn.32xlarge': 18.88, 'db.m6idn.4xlarge': 2.36, 'db.m6idn.8xlarge': 4.72, 'db.m6idn.large': 0.295,
    'db.m6idn.xlarge': 0.59, 'db.m8gd.12xlarge': 4.7424, 'db.m8gd.16xlarge': 6.3232, 'db.m8gd.24xlarge': 9.4848,
    'db.m8gd.2xlarge': 0.7904, 'db.m8gd.48xlarge': 18.9696, 'db.m8gd.4xlarge': 1.5808, 'db.m8gd.8xlarge': 3.1616,
    'db.m8gd.large': 0.1976, 'db.m8gd.xlarge': 0.3952, 'db.r5d.12xlarge': 6.857, 'db.r5d.16xlarge': 9.143,
    'db.r5d.24xlarge': 13.714, 'db.r5d.2xlarge': 1.143, 'db.r5d.4xlarge': 2.286, 'db.r5d.8xlarge': 4.571,
    'db.r5d.large': 0.286, 'db.r5d.xlarge': 0.571, 'db.r6gd.12xlarge': 6.171, 'db.r6gd.16xlarge': 8.229,
    'db.r6gd.2xlarge': 1.029, 'db.r6gd.4xlarge': 2.057, 'db.r6gd.8xlarge': 4.114, 'db.r6gd.large': 0.257,
    'db.r6gd.xlarge': 0.514, 'db.r6id.12xlarge': 7.157, 'db.r6id.16xlarge': 9.543, 'db.r6id.24xlarge': 14.314,
    'db.r6id.2xlarge': 1.193, 'db.r6id.32xlarge': 19.086, 'db.r6id.4xlarge': 2.386, 'db.r6id.8xlarge': 4.771,
    'db.r6id.large': 0.298, 'db.r6id.xlarge': 0.596, 'db.r6idn.12xlarge': 9.304, 'db.r6idn.16xlarge': 12.405,
    'db.r6idn.24xlarge': 18.608, 'db.r6idn.2xlarge': 1.551, 'db.r6idn.32xlarge': 24.81, 'db.r6idn.4xlarge': 3.101,
    'db.r6idn.8xlarge': 6.203, 'db.r6idn.large': 0.388, 'db.r6idn.xlarge': 0.775, 'db.r8gd.12xlarge': 6.552,
    'db.r8gd.16xlarge': 8.736, 'db.r8gd.24xlarge': 13.104, 'db.r8gd.2xlarge': 1.092, 'db.r8gd.48xlarge': 26.208,
    'db.r8gd.4xlarge': 2.184, 'db.r8gd.8xlarge': 4.368, 'db.r8gd.large': 0.273, 'db.r8gd.xlarge': 0.546,
    'db.x2iedn.16xlarge': 30.432, 'db.x2iedn.24xlarge': 45.648, 'db.x2iedn.2xlarge': 3.804, 'db.x2iedn.32xlarge': 60.864,
    'db.x2iedn.4xlarge': 7.608, 'db.x2iedn.8xlarge': 15.216, 'db.x2iedn.xlarge': 1.902,
    # every other class of the price list (AmazonRDS us-east-1 bulk file, 2026-12-10, MySQL
    # Single-AZ OnDemand; RDS for MariaDB costs the same): the family scaling left 122 of
    # them unpriced (db.m7i, db.r8g, db.x2g ...) and mispriced 12 (db.m4, db.m7g, db.r7g)
    'db.m1.small': 0.055, 'db.m1.medium': 0.115, 'db.m1.large': 0.23, 'db.m1.xlarge': 0.465, 'db.m2.xlarge': 0.33,
    'db.m2.2xlarge': 0.66, 'db.m2.4xlarge': 1.32, 'db.m3.medium': 0.09, 'db.m3.large': 0.185, 'db.m3.xlarge': 0.37,
    'db.m3.2xlarge': 0.74, 'db.m4.xlarge': 0.35, 'db.m4.2xlarge': 0.7, 'db.m4.4xlarge': 1.401,
    'db.m4.10xlarge': 3.502, 'db.m4.16xlarge': 5.6, 'db.m6i.xlarge': 0.342, 'db.m6i.2xlarge': 0.684,
    'db.m6i.4xlarge': 1.368, 'db.m6i.8xlarge': 2.736, 'db.m6i.12xlarge': 4.104, 'db.m6i.16xlarge': 5.472,
    'db.m6i.24xlarge': 8.208, 'db.m6i.32xlarge': 10.944, 'db.m6in.large': 0.258, 'db.m6in.xlarge': 0.516,
    'db.m6in.2xlarge': 1.033, 'db.m6in.4xlarge': 2.066, 'db.m6in.8xlarge': 4.131, 'db.m6in.12xlarge': 6.197,
    'db.m6in.16xlarge': 8.262, 'db.m6in.24xlarge': 12.394, 'db.m6in.32xlarge': 16.525, 'db.m7g.xlarge': 0.337,
    'db.m7g.2xlarge': 0.674, 'db.m7g.4xlarge': 1.348, 'db.m7g.8xlarge': 2.696, 'db.m7g.12xlarge': 4.044,
    'db.m7g.16xlarge': 5.392, 'db.m7i.large': 0.178, 'db.m7i.xlarge': 0.356, 'db.m7i.2xlarge': 0.712,
    'db.m7i.4xlarge': 1.424, 'db.m7i.8xlarge': 2.848, 'db.m7i.12xlarge': 4.272, 'db.m7i.16xlarge': 5.696,
    'db.m7i.24xlarge': 8.544, 'db.m7i.48xlarge': 17.088, 'db.m8a.large': 0.2149, 'db.m8a.xlarge': 0.4298,
    'db.m8a.2xlarge': 0.8596, 'db.m8a.4xlarge': 1.7192, 'db.m8a.8xlarge': 3.4384, 'db.m8a.12xlarge': 5.1576,
    'db.m8a.16xlarge': 6.8768, 'db.m8a.24xlarge': 10.3152, 'db.m8a.48xlarge': 20.6304, 'db.m8g.large': 0.168,
    'db.m8g.xlarge': 0.336, 'db.m8g.2xlarge': 0.672, 'db.m8g.4xlarge': 1.344, 'db.m8g.8xlarge': 2.688,
    'db.m8g.12xlarge': 4.032, 'db.m8g.16xlarge': 5.376, 'db.m8g.24xlarge': 8.064, 'db.m8g.48xlarge': 16.128,
    'db.m9g.large': 0.183, 'db.m9g.xlarge': 0.366, 'db.m9g.2xlarge': 0.732, 'db.m9g.4xlarge': 1.465,
    'db.m9g.8xlarge': 2.93, 'db.m9g.12xlarge': 4.395, 'db.m9g.16xlarge': 5.86, 'db.m9g.24xlarge': 8.79,
    'db.m9g.48xlarge': 17.58, 'db.r3.large': 0.24, 'db.r3.xlarge': 0.475, 'db.r3.2xlarge': 0.945,
    'db.r3.4xlarge': 1.89, 'db.r3.8xlarge': 3.78, 'db.r4.xlarge': 0.48, 'db.r4.2xlarge': 0.96, 'db.r4.4xlarge': 1.92,
    'db.r4.8xlarge': 3.84, 'db.r4.16xlarge': 7.68, 'db.r5b.large': 0.296, 'db.r5b.xlarge': 0.592,
    'db.r5b.2xlarge': 1.184, 'db.r5b.4xlarge': 2.368, 'db.r5b.8xlarge': 4.736, 'db.r5b.12xlarge': 7.104,
    'db.r5b.16xlarge': 9.472, 'db.r5b.24xlarge': 14.208, 'db.r6i.xlarge': 0.48, 'db.r6i.2xlarge': 0.96,
    'db.r6i.4xlarge': 1.92, 'db.r6i.8xlarge': 3.84, 'db.r6i.12xlarge': 5.76, 'db.r6i.16xlarge': 7.68,
    'db.r6i.24xlarge': 11.52, 'db.r6i.32xlarge': 15.36, 'db.r6in.large': 0.346, 'db.r6in.xlarge': 0.692,
    'db.r6in.2xlarge': 1.384, 'db.r6in.4xlarge': 2.767, 'db.r6in.8xlarge': 5.534, 'db.r6in.12xlarge': 8.302,
    'db.r6in.16xlarge': 11.069, 'db.r6in.24xlarge': 16.603, 'db.r6in.32xlarge': 22.138, 'db.r7g.xlarge': 0.478,
    'db.r7g.2xlarge': 0.956, 'db.r7g.4xlarge': 1.913, 'db.r7g.8xlarge': 3.825, 'db.r7g.12xlarge': 5.738,
    'db.r7g.16xlarge': 7.65, 'db.r7i.large': 0.25, 'db.r7i.xlarge': 0.5, 'db.r7i.2xlarge': 1.0,
    'db.r7i.4xlarge': 2.0, 'db.r7i.8xlarge': 4.0, 'db.r7i.12xlarge': 6.0, 'db.r7i.16xlarge': 8.0,
    'db.r7i.24xlarge': 12.0, 'db.r7i.48xlarge': 24.0, 'db.r8a.large': 0.3019, 'db.r8a.xlarge': 0.6038,
    'db.r8a.2xlarge': 1.2076, 'db.r8a.4xlarge': 2.4152, 'db.r8a.8xlarge': 4.8304, 'db.r8a.12xlarge': 7.2456,
    'db.r8a.16xlarge': 9.6608, 'db.r8a.24xlarge': 14.4912, 'db.r8a.48xlarge': 28.9824, 'db.r8g.large': 0.239,
    'db.r8g.xlarge': 0.478, 'db.r8g.2xlarge': 0.956, 'db.r8g.4xlarge': 1.912, 'db.r8g.8xlarge': 3.824,
    'db.r8g.12xlarge': 5.736, 'db.r8g.16xlarge': 7.648, 'db.r8g.24xlarge': 11.472, 'db.r8g.48xlarge': 22.944,
    'db.r9g.large': 0.2402, 'db.r9g.xlarge': 0.4804, 'db.r9g.2xlarge': 0.9608, 'db.r9g.4xlarge': 1.9216,
    'db.r9g.8xlarge': 3.8432, 'db.r9g.12xlarge': 5.7648, 'db.r9g.16xlarge': 7.6864, 'db.r9g.24xlarge': 11.5296,
    'db.r9g.48xlarge': 23.0592, 'db.t1.micro': 0.025, 'db.t2.small': 0.034, 'db.t2.medium': 0.068,
    'db.t2.large': 0.136, 'db.t2.xlarge': 0.272, 'db.t2.2xlarge': 0.544, 'db.x2g.large': 0.326,
    'db.x2g.xlarge': 0.652, 'db.x2g.2xlarge': 1.304, 'db.x2g.4xlarge': 2.608, 'db.x2g.8xlarge': 5.216,
    'db.x2g.12xlarge': 7.824, 'db.x2g.16xlarge': 10.432,
}

# RDS for PostgreSQL Single-AZ on-demand, us-east-1, $/hour, where it differs from
# MySQL (same bulk file: the other 216 classes cost the same for both engines)
RDS_POSTGRES_HOURLY: dict = {
    'db.m1.small': 0.06, 'db.m1.medium': 0.12, 'db.m1.large': 0.245, 'db.m1.xlarge': 0.49, 'db.m2.xlarge': 0.345,
    'db.m2.2xlarge': 0.69, 'db.m2.4xlarge': 1.39, 'db.m3.medium': 0.095, 'db.m3.large': 0.195, 'db.m3.xlarge': 0.39,
    'db.m3.2xlarge': 0.775, 'db.m4.large': 0.182, 'db.m4.xlarge': 0.365, 'db.m4.2xlarge': 0.73,
    'db.m4.4xlarge': 1.461, 'db.m4.10xlarge': 3.654, 'db.m4.16xlarge': 5.844, 'db.m5.large': 0.178,
    'db.m5.xlarge': 0.356, 'db.m5.2xlarge': 0.712, 'db.m5.4xlarge': 1.424, 'db.m5.8xlarge': 2.848,
    'db.m5.12xlarge': 4.272, 'db.m5.16xlarge': 5.696, 'db.m5.24xlarge': 8.544, 'db.m6g.large': 0.159,
    'db.m6g.xlarge': 0.318, 'db.m6g.2xlarge': 0.636, 'db.m6g.4xlarge': 1.272, 'db.m6g.8xlarge': 2.544,
    'db.m6g.12xlarge': 3.816, 'db.m6g.16xlarge': 5.088, 'db.m6i.large': 0.178, 'db.m6i.xlarge': 0.356,
    'db.m6i.2xlarge': 0.712, 'db.m6i.4xlarge': 1.424, 'db.m6i.8xlarge': 2.848, 'db.m6i.12xlarge': 4.272,
    'db.m6i.16xlarge': 5.696, 'db.m6i.24xlarge': 8.544, 'db.m6i.32xlarge': 11.392, 'db.r3.large': 0.25,
    'db.r3.xlarge': 0.5, 'db.r3.2xlarge': 0.995, 'db.r3.4xlarge': 1.99, 'db.r3.8xlarge': 3.98, 'db.r4.large': 0.25,
    'db.r4.xlarge': 0.5, 'db.r4.2xlarge': 1.0, 'db.r4.4xlarge': 2.0, 'db.r4.8xlarge': 4.0, 'db.r4.16xlarge': 8.0,
    'db.r5.large': 0.25, 'db.r5.xlarge': 0.5, 'db.r5.2xlarge': 1.0, 'db.r5.4xlarge': 2.0, 'db.r5.8xlarge': 4.0,
    'db.r5.12xlarge': 6.0, 'db.r5.16xlarge': 8.0, 'db.r5.24xlarge': 12.0, 'db.r6g.large': 0.225,
    'db.r6g.xlarge': 0.45, 'db.r6g.2xlarge': 0.899, 'db.r6g.4xlarge': 1.798, 'db.r6g.8xlarge': 3.597,
    'db.r6g.12xlarge': 5.395, 'db.r6g.16xlarge': 7.194, 'db.r6i.large': 0.25, 'db.r6i.xlarge': 0.5,
    'db.r6i.2xlarge': 1.0, 'db.r6i.4xlarge': 2.0, 'db.r6i.8xlarge': 4.0, 'db.r6i.12xlarge': 6.0,
    'db.r6i.16xlarge': 8.0, 'db.r6i.24xlarge': 12.0, 'db.r6i.32xlarge': 16.0, 'db.t1.micro': 0.026,
    'db.t2.micro': 0.018, 'db.t2.small': 0.036, 'db.t2.medium': 0.073, 'db.t2.large': 0.145, 'db.t2.xlarge': 0.29,
    'db.t2.2xlarge': 0.58, 'db.t3.micro': 0.018, 'db.t3.small': 0.036, 'db.t3.medium': 0.072, 'db.t3.large': 0.145,
    'db.t3.xlarge': 0.29, 'db.t3.2xlarge': 0.579,
}
# the PostgreSQL table, the MySQL price where both are the same
_RDS_POSTGRES_ALL: dict = {**RDS_HOURLY, **RDS_POSTGRES_HOURLY}

# RDS for Db2 Single-AZ on-demand, us-east-1, $/hour (same bulk file; the AWS price,
# without the IBM licence, the same for bring-your-own-license and Marketplace):
# Standard Edition (db2-se) costs what PostgreSQL does on all its 42 classes,
# Advanced Edition (db2-ae) too but on these 7 (up to $0.003/hour apart)
RDS_DB2_AE_HOURLY: dict = {
    'db.m6in.2xlarge': 1.032, 'db.m6in.4xlarge': 2.064, 'db.m6in.8xlarge': 4.128, 'db.r6idn.2xlarge': 1.552,
    'db.r6idn.4xlarge': 3.104, 'db.r6in.4xlarge': 2.768, 'db.t3.2xlarge': 0.58,
}
_RDS_DB2_AE_ALL: dict = {**_RDS_POSTGRES_ALL, **RDS_DB2_AE_HOURLY}

# RDS for Oracle bring-your-own-license Single-AZ on-demand, us-east-1, $/hour
# (same bulk file, Enterprise Edition; Standard Edition 2 has the same prices on its
# 151 classes, but for db.m8i / db.r8i.metal-96xl, under $0.001/hour apart). From 7%
# below to about the MySQL price; RDS Custom for Oracle has other prices (not listed:
# engine_price_note). Licence-included Standard Edition 2: RDS_ORACLE_SE2_LI_HOURLY.
RDS_ORACLE_BYOL_HOURLY: dict = {
    'db.m3.medium': 0.09, 'db.m3.large': 0.185, 'db.m3.xlarge': 0.37, 'db.m3.2xlarge': 0.74, 'db.m4.large': 0.175,
    'db.m4.xlarge': 0.35, 'db.m4.2xlarge': 0.7, 'db.m4.4xlarge': 1.401, 'db.m4.10xlarge': 3.502,
    'db.m4.16xlarge': 5.6064, 'db.m5.large': 0.171, 'db.m5.xlarge': 0.342, 'db.m5.2xlarge': 0.684,
    'db.m5.4xlarge': 1.368, 'db.m5.8xlarge': 2.736, 'db.m5.12xlarge': 4.104, 'db.m5.16xlarge': 5.472,
    'db.m5.24xlarge': 8.208, 'db.m5d.large': 0.201, 'db.m5d.xlarge': 0.403, 'db.m5d.2xlarge': 0.805,
    'db.m5d.4xlarge': 1.61, 'db.m5d.8xlarge': 3.22, 'db.m5d.12xlarge': 4.83, 'db.m5d.16xlarge': 6.441,
    'db.m5d.24xlarge': 9.661, 'db.m6i.large': 0.171, 'db.m6i.xlarge': 0.342, 'db.m6i.2xlarge': 0.684,
    'db.m6i.4xlarge': 1.368, 'db.m6i.8xlarge': 2.736, 'db.m6i.12xlarge': 4.104, 'db.m6i.16xlarge': 5.472,
    'db.m6i.24xlarge': 8.208, 'db.m6i.32xlarge': 10.944, 'db.m6i.metal': 8.208, 'db.m6id.large': 0.224,
    'db.m6id.xlarge': 0.448, 'db.m6id.2xlarge': 0.896, 'db.m6id.4xlarge': 1.792, 'db.m6id.8xlarge': 3.584,
    'db.m6id.12xlarge': 5.376, 'db.m6id.16xlarge': 7.168, 'db.m6id.24xlarge': 10.752, 'db.m6id.32xlarge': 14.336,
    'db.m6id.metal': 10.752, 'db.m6in.large': 0.258, 'db.m6in.xlarge': 0.516, 'db.m6in.2xlarge': 1.032,
    'db.m6in.4xlarge': 2.064, 'db.m6in.8xlarge': 4.128, 'db.m6in.12xlarge': 6.192, 'db.m6in.16xlarge': 8.256,
    'db.m6in.24xlarge': 12.384, 'db.m6in.32xlarge': 16.512, 'db.m6in.metal': 12.384, 'db.m7i.large': 0.178,
    'db.m7i.xlarge': 0.356, 'db.m7i.2xlarge': 0.712, 'db.m7i.4xlarge': 1.424, 'db.m7i.8xlarge': 2.848,
    'db.m7i.12xlarge': 4.272, 'db.m7i.16xlarge': 5.696, 'db.m7i.24xlarge': 8.544, 'db.m7i.metal-24xl': 6.408,
    'db.m7i.48xlarge': 17.088, 'db.m7i.metal-48xl': 12.816, 'db.m8i.large': 0.19, 'db.m8i.xlarge': 0.37,
    'db.m8i.2xlarge': 0.75, 'db.m8i.4xlarge': 1.5, 'db.m8i.8xlarge': 2.99, 'db.m8i.12xlarge': 4.49,
    'db.m8i.16xlarge': 5.98, 'db.m8i.24xlarge': 8.97, 'db.m8i.32xlarge': 11.96, 'db.m8i.48xlarge': 17.94,
    'db.m8i.metal-48xl': 13.46, 'db.m8i.metal-96xl': 26.9136, 'db.r3.large': 0.24, 'db.r3.xlarge': 0.475,
    'db.r3.2xlarge': 0.945, 'db.r3.4xlarge': 1.89, 'db.r4.large': 0.24, 'db.r4.xlarge': 0.48, 'db.r4.2xlarge': 0.96,
    'db.r4.4xlarge': 1.92, 'db.r4.8xlarge': 3.84, 'db.r4.16xlarge': 7.68, 'db.r5.large': 0.233,
    'db.r5.large.tpc1.mem2x': 0.466, 'db.r5.xlarge': 0.466, 'db.r5.xlarge.tpc2.mem2x': 0.932,
    'db.r5.xlarge.tpc2.mem4x': 1.864, 'db.r5.2xlarge': 0.932, 'db.r5.2xlarge.tpc1.mem2x': 1.864,
    'db.r5.2xlarge.tpc2.mem4x': 3.728, 'db.r5.2xlarge.tpc2.mem8x': 7.456, 'db.r5.4xlarge': 1.864,
    'db.r5.4xlarge.tpc2.mem2x': 3.728, 'db.r5.4xlarge.tpc2.mem3x': 5.592, 'db.r5.4xlarge.tpc2.mem4x': 7.456,
    'db.r5.6xlarge.tpc2.mem4x': 11.184, 'db.r5.8xlarge': 3.728, 'db.r5.8xlarge.tpc2.mem3x': 11.184,
    'db.r5.12xlarge': 5.592, 'db.r5.12xlarge.tpc2.mem2x': 11.184, 'db.r5.16xlarge': 7.456, 'db.r5.24xlarge': 11.184,
    'db.r5b.large': 0.276, 'db.r5b.large.tpc1.mem2x': 0.551, 'db.r5b.xlarge': 0.551,
    'db.r5b.xlarge.tpc2.mem2x': 1.103, 'db.r5b.xlarge.tpc2.mem4x': 2.205, 'db.r5b.2xlarge': 1.103,
    'db.r5b.2xlarge.tpc1.mem2x': 2.205, 'db.r5b.2xlarge.tpc2.mem4x': 4.41, 'db.r5b.2xlarge.tpc2.mem8x': 8.821,
    'db.r5b.4xlarge': 2.205, 'db.r5b.4xlarge.tpc2.mem2x': 4.41, 'db.r5b.4xlarge.tpc2.mem3x': 6.615,
    'db.r5b.4xlarge.tpc2.mem4x': 8.821, 'db.r5b.6xlarge.tpc2.mem4x': 13.231, 'db.r5b.8xlarge': 4.41,
    'db.r5b.8xlarge.tpc2.mem3x': 13.231, 'db.r5b.12xlarge': 6.615, 'db.r5b.16xlarge': 8.821,
    'db.r5b.24xlarge': 13.231, 'db.r5d.large': 0.266, 'db.r5d.xlarge': 0.533, 'db.r5d.2xlarge': 1.065,
    'db.r5d.4xlarge': 2.131, 'db.r5d.8xlarge': 4.261, 'db.r5d.12xlarge': 6.392, 'db.r5d.16xlarge': 8.522,
    'db.r5d.24xlarge': 12.783, 'db.r6i.large': 0.233, 'db.r6i.large.tpc1.mem2x': 0.466, 'db.r6i.xlarge': 0.466,
    'db.r6i.xlarge.tpc2.mem2x': 0.932, 'db.r6i.xlarge.tpc2.mem4x': 1.864, 'db.r6i.2xlarge': 0.932,
    'db.r6i.2xlarge.tpc1.mem2x': 1.864, 'db.r6i.2xlarge.tpc2.mem4x': 3.728, 'db.r6i.2xlarge.tpc2.mem8x': 7.456,
    'db.r6i.4xlarge': 1.864, 'db.r6i.4xlarge.tpc2.mem2x': 3.728, 'db.r6i.4xlarge.tpc2.mem3x': 5.592,
    'db.r6i.4xlarge.tpc2.mem4x': 7.456, 'db.r6i.6xlarge.tpc2.mem4x': 11.184, 'db.r6i.8xlarge': 3.728,
    'db.r6i.8xlarge.tpc2.mem3x': 11.184, 'db.r6i.8xlarge.tpc2.mem4x': 14.912, 'db.r6i.12xlarge': 5.592,
    'db.r6i.16xlarge': 7.456, 'db.r6i.24xlarge': 11.184, 'db.r6i.32xlarge': 14.912, 'db.r6i.metal': 11.184,
    'db.r6id.large': 0.298, 'db.r6id.xlarge': 0.596, 'db.r6id.2xlarge': 1.192, 'db.r6id.4xlarge': 2.384,
    'db.r6id.8xlarge': 4.768, 'db.r6id.12xlarge': 7.152, 'db.r6id.16xlarge': 9.536, 'db.r6id.24xlarge': 14.304,
    'db.r6id.32xlarge': 19.072, 'db.r6id.metal': 14.304, 'db.r6in.large': 0.346, 'db.r6in.xlarge': 0.692,
    'db.r6in.2xlarge': 1.384, 'db.r6in.4xlarge': 2.768, 'db.r6in.8xlarge': 5.536, 'db.r6in.12xlarge': 8.304,
    'db.r6in.16xlarge': 11.072, 'db.r6in.24xlarge': 16.608, 'db.r6in.32xlarge': 22.144, 'db.r6in.metal': 16.608,
    'db.r7i.large': 0.25, 'db.r7i.xlarge': 0.5, 'db.r7i.xlarge.tpc2.mem2x': 1.0, 'db.r7i.xlarge.tpc2.mem4x': 2.0,
    'db.r7i.2xlarge': 1.0, 'db.r7i.2xlarge.tpc2.mem4x': 4.0, 'db.r7i.2xlarge.tpc2.mem8x': 8.0,
    'db.r7i.3xlarge.tpc2.mem4x': 6.0, 'db.r7i.4xlarge': 2.0, 'db.r7i.4xlarge.tpc2.mem2x': 4.0,
    'db.r7i.4xlarge.tpc2.mem3x': 6.0, 'db.r7i.4xlarge.tpc2.mem4x': 8.0, 'db.r7i.6xlarge.tpc2.mem2x': 6.0,
    'db.r7i.6xlarge.tpc2.mem4x': 12.0, 'db.r7i.8xlarge': 4.0, 'db.r7i.8xlarge.tpc2.mem2x': 8.0,
    'db.r7i.8xlarge.tpc2.mem3x': 12.0, 'db.r7i.12xlarge': 6.0, 'db.r7i.16xlarge': 8.0, 'db.r7i.24xlarge': 12.0,
    'db.r7i.metal-24xl': 9.0, 'db.r7i.48xlarge': 24.0, 'db.r7i.metal-48xl': 18.0, 'db.r8i.large': 0.26,
    'db.r8i.xlarge': 0.53, 'db.r8i.2xlarge': 1.05, 'db.r8i.4xlarge': 2.1, 'db.r8i.8xlarge': 4.2,
    'db.r8i.12xlarge': 6.3, 'db.r8i.16xlarge': 8.4, 'db.r8i.24xlarge': 12.6, 'db.r8i.32xlarge': 16.8,
    'db.r8i.48xlarge': 25.2, 'db.r8i.metal-48xl': 18.9, 'db.r8i.metal-96xl': 37.80136054, 'db.t2.micro': 0.017,
    'db.t2.small': 0.034, 'db.t2.medium': 0.068, 'db.t2.large': 0.136, 'db.t2.xlarge': 0.272, 'db.t2.2xlarge': 0.544,
    'db.t3.small': 0.034, 'db.t3.medium': 0.068, 'db.t3.large': 0.136, 'db.t3.xlarge': 0.272, 'db.t3.2xlarge': 0.544,
    'db.x1.16xlarge': 11.2, 'db.x1.32xlarge': 22.4, 'db.x1e.xlarge': 1.4011, 'db.x1e.2xlarge': 2.8022,
    'db.x1e.4xlarge': 5.6045, 'db.x1e.8xlarge': 11.209, 'db.x1e.16xlarge': 22.4179, 'db.x1e.32xlarge': 44.8358,
    'db.x2idn.16xlarge': 11.2, 'db.x2idn.24xlarge': 16.8, 'db.x2idn.32xlarge': 22.4, 'db.x2idn.metal': 16.8,
    'db.x2iedn.xlarge': 1.902, 'db.x2iedn.2xlarge': 3.804, 'db.x2iedn.4xlarge': 7.608, 'db.x2iedn.8xlarge': 15.216,
    'db.x2iedn.16xlarge': 30.432, 'db.x2iedn.24xlarge': 45.648, 'db.x2iedn.32xlarge': 60.864,
    'db.x2iedn.metal': 45.648, 'db.x2iezn.2xlarge': 3.036, 'db.x2iezn.4xlarge': 6.072, 'db.x2iezn.6xlarge': 9.107,
    'db.x2iezn.8xlarge': 12.143, 'db.x2iezn.12xlarge': 18.215, 'db.x2iezn.metal': 13.661, 'db.z1d.large': 0.342,
    'db.z1d.xlarge': 0.683, 'db.z1d.2xlarge': 1.368, 'db.z1d.3xlarge': 2.052, 'db.z1d.6xlarge': 4.104,
    'db.z1d.12xlarge': 8.208,
}

# RDS for Oracle Standard Edition 2 licence-included Single-AZ on-demand, us-east-1, $/hour
# (same bulk file: the licence is in the price, 2 to 2.6x the MySQL one). Oracle Enterprise
# Edition has no licence-included offer: priced at the MySQL rate, with a note.
RDS_ORACLE_SE2_LI_HOURLY: dict = {
    'db.m3.medium': 0.226, 'db.m3.large': 0.452, 'db.m3.xlarge': 0.903, 'db.m3.2xlarge': 1.806, 'db.m4.large': 0.442,
    'db.m4.xlarge': 0.885, 'db.m4.2xlarge': 1.768, 'db.m4.4xlarge': 3.537, 'db.m5.large': 0.438,
    'db.m5.xlarge': 0.876, 'db.m5.2xlarge': 1.752, 'db.m5.4xlarge': 3.504, 'db.m8i.large': 0.438,
    'db.m8i.xlarge': 0.876, 'db.m8i.2xlarge': 1.752, 'db.m8i.4xlarge': 3.504, 'db.r3.large': 0.489,
    'db.r3.xlarge': 0.978, 'db.r3.2xlarge': 1.957, 'db.r3.4xlarge': 3.913, 'db.r4.large': 0.4892,
    'db.r4.xlarge': 0.9784, 'db.r4.2xlarge': 1.9568, 'db.r4.4xlarge': 3.9136, 'db.r5.large': 0.482,
    'db.r5.xlarge': 0.964, 'db.r5.2xlarge': 1.928, 'db.r5.4xlarge': 3.856, 'db.r6i.large': 0.482,
    'db.r6i.xlarge': 0.964, 'db.r6i.2xlarge': 1.928, 'db.r6i.4xlarge': 3.856, 'db.r8i.large': 0.482,
    'db.r8i.xlarge': 0.964, 'db.r8i.2xlarge': 1.928, 'db.r8i.4xlarge': 3.856, 'db.t2.micro': 0.038,
    'db.t2.small': 0.075, 'db.t2.medium': 0.151, 'db.t2.large': 0.302, 'db.t2.xlarge': 0.604, 'db.t2.2xlarge': 1.208,
    'db.t3.small': 0.075, 'db.t3.medium': 0.15, 'db.t3.large': 0.3, 'db.t3.xlarge': 0.6, 'db.t3.2xlarge': 1.2,
    'db.x2iedn.4xlarge': 16.74,
}

# RDS for SQL Server Single-AZ on-demand, us-east-1, $/hour (same bulk file): on these
# families (db.m7i, db.r7i, db.m8a, db.r8a, db.m8i, db.m8id, db.r8i, db.r8id, db.x2m) the price
# list bills the licences apart ("Unbundled Licensing"): the instance price is the same for
# every edition and licence model offering the class, the licence fees per vCPU come on top
# (SQLSERVER_WINDOWS_VCPU_HOURLY, SQLSERVER_LICENCE_VCPU_HOURLY: rds_monthly adds them).
# Licence-included SQL Server on the older families, whose licence is in the price, is priced
# at the MySQL rate, with a note (not listed: Enterprise's and Web's Multi-AZ price there is
# 1.3 to 1.9x the Single-AZ one, which the checks double).
RDS_SQLSERVER_HOURLY: dict = {
    'db.m7i.large': 0.178, 'db.m7i.xlarge': 0.356, 'db.m7i.2xlarge': 0.712, 'db.m7i.4xlarge': 1.424,
    'db.m7i.8xlarge': 2.848, 'db.m7i.12xlarge': 4.272, 'db.m7i.16xlarge': 5.696, 'db.m7i.24xlarge': 8.544,
    'db.m7i.48xlarge': 17.088, 'db.m8a.large': 0.2047, 'db.m8a.xlarge': 0.4094, 'db.m8a.2xlarge': 0.819,
    'db.m8a.4xlarge': 1.6379, 'db.m8a.8xlarge': 3.2757, 'db.m8a.12xlarge': 4.9136, 'db.m8a.16xlarge': 6.5514,
    'db.m8i.large': 0.178, 'db.m8i.xlarge': 0.356, 'db.m8i.2xlarge': 0.712, 'db.m8i.4xlarge': 1.424,
    'db.m8i.8xlarge': 2.848, 'db.m8i.12xlarge': 4.272, 'db.m8i.16xlarge': 5.696, 'db.m8i.24xlarge': 8.544,
    'db.m8i.32xlarge': 11.392, 'db.m8i.48xlarge': 17.088, 'db.m8i.96xlarge': 34.176, 'db.m8id.large': 0.2236,
    'db.m8id.xlarge': 0.4472, 'db.m8id.2xlarge': 0.8943, 'db.m8id.4xlarge': 1.7886, 'db.m8id.8xlarge': 3.5773,
    'db.m8id.12xlarge': 5.3659, 'db.m8id.16xlarge': 7.1546, 'db.m8id.24xlarge': 10.7319, 'db.m8id.32xlarge': 14.3092,
    'db.m8id.48xlarge': 21.4638, 'db.m8id.96xlarge': 42.9275, 'db.r7i.large': 0.25, 'db.r7i.xlarge': 0.5,
    'db.r7i.2xlarge': 1.0, 'db.r7i.4xlarge': 2.0, 'db.r7i.8xlarge': 4.0, 'db.r7i.12xlarge': 6.0,
    'db.r7i.16xlarge': 8.0, 'db.r7i.24xlarge': 12.0, 'db.r7i.48xlarge': 24.0, 'db.r8a.large': 0.2878,
    'db.r8a.xlarge': 0.5754, 'db.r8a.2xlarge': 1.1508, 'db.r8a.4xlarge': 2.3019, 'db.r8a.8xlarge': 4.6037,
    'db.r8a.12xlarge': 6.9054, 'db.r8a.16xlarge': 9.2073, 'db.r8i.large': 0.25, 'db.r8i.xlarge': 0.5,
    'db.r8i.2xlarge': 1.0, 'db.r8i.4xlarge': 2.0, 'db.r8i.8xlarge': 4.0, 'db.r8i.12xlarge': 6.0,
    'db.r8i.16xlarge': 8.0, 'db.r8i.24xlarge': 12.0, 'db.r8i.32xlarge': 16.0, 'db.r8i.48xlarge': 24.0,
    'db.r8i.96xlarge': 48.0, 'db.r8id.large': 0.309, 'db.r8id.xlarge': 0.618, 'db.r8id.2xlarge': 1.2361,
    'db.r8id.4xlarge': 2.4722, 'db.r8id.8xlarge': 4.9444, 'db.r8id.12xlarge': 7.4165, 'db.r8id.16xlarge': 9.8887,
    'db.r8id.24xlarge': 14.8331, 'db.r8id.32xlarge': 19.7774, 'db.r8id.48xlarge': 29.6662,
    'db.r8id.96xlarge': 59.3323, 'db.x2m.xlarge': 1.902, 'db.x2m.2xlarge': 3.804, 'db.x2m.4xlarge': 7.608,
    'db.x2m.8xlarge': 15.216, 'db.x2m.16xlarge': 30.432, 'db.x2m.24xlarge': 45.648, 'db.x2m.32xlarge': 60.864,
}
# Enterprise Developer on the older families (no licence fee either): $/hour
RDS_SQLSERVER_DEV_EE_HOURLY: dict = {
    'db.m6i.xlarge': 0.6, 'db.m6i.2xlarge': 1.2, 'db.m6i.4xlarge': 2.4, 'db.m6i.8xlarge': 4.8,
    'db.m6i.12xlarge': 7.2, 'db.m6i.16xlarge': 9.6, 'db.m6i.24xlarge': 14.4, 'db.m6i.32xlarge': 19.2,
    'db.r6i.xlarge': 0.744, 'db.r6i.2xlarge': 1.488, 'db.r6i.4xlarge': 2.976, 'db.r6i.8xlarge': 5.952,
    'db.r6i.12xlarge': 8.928, 'db.r6i.16xlarge': 11.904, 'db.r6i.24xlarge': 17.856, 'db.r6i.32xlarge': 23.808,
}
_RDS_SQLSERVER_DEV_EE_ALL: dict = {**RDS_SQLSERVER_HOURLY, **RDS_SQLSERVER_DEV_EE_HOURLY}
_SQLSERVER_UNBUNDLED = frozenset(klass.rpartition('.')[0] for klass in RDS_SQLSERVER_HOURLY)
# the editions offered on those families (Express is not)
_SQLSERVER_EDITIONS = ('sqlserver-ee', 'sqlserver-se', 'sqlserver-web')

# Licence fees of RDS for SQL Server on those families, us-east-1, $ per vCPU-hour (AWS Price
# List, AmazonRDSOCPULicenseFees bulk file, version 20261120224014, "Amazon RDS Optimize CPU
# License Included Third Party Fees"): the Windows Server licence for every edition, Developer
# Edition and bring-your-own-media included (WindowsOSLicenseUsage), the SQL Server licence for
# licence-included Enterprise, Standard and Web (SQLServerLicenseUsage). "Windows Server and SQL
# Server licensing costs are based on vCPU count" (RDS User Guide, "Optimize CPUs for RDS for
# SQL Server instances"); "Microsoft charges for a minimum of 4 vCPUs for the SQL Server
# licenses" ("DB instance classes that support Optimize CPU"; said of the SQL Server licence
# only). Multi-AZ: the instance is billed twice (the price list's Multi-AZ instance prices are
# twice the Single-AZ ones), the SQL Server licence once: "RDS optimizes to reduce SQL Server
# software charges for only a single active node" (What's New, 2025-12, "Amazon RDS for SQL
# Server launches optimize CPU with new generation instances"). Whether the standby's Windows
# licence is billed is not documented (the fee file has no deployment option; "no additional
# licensing requirements for Multi-AZ deployments", "Licensing Microsoft SQL Server on Amazon
# RDS"): counted once too, so no saving is overstated, and the risk says what it would add
# (standby_windows_note).
SQLSERVER_WINDOWS_VCPU_HOURLY = 0.046
SQLSERVER_LICENCE_VCPU_HOURLY = {'sqlserver-ee': 0.375, 'sqlserver-se': 0.12, 'sqlserver-web': 0.017}
_SQLSERVER_LICENCE_MIN_VCPUS = 4
_AMD_FAMILIES = ('db.m8a', 'db.r8a')   # one vCPU per core at every size


def sqlserver_vcpus(instance_class, processor_features=None):
    """vCPUs of an RDS for SQL Server instance of the unbundled families, those its licence
    fees are billed for; None when unknown (a class not in the price list, unreadable
    processor features).

    By default (RDS User Guide, "DB instance classes that support Optimize CPU", and the
    price list's vCPU column): large 2, xlarge 4 (Intel and db.x2m: two threads per core);
    from 2xlarge one vCPU per core, half the EC2 vCPUs (simultaneous multithreading disabled
    on Intel and db.x2m, half the cores on AMD): 2xlarge 4, 4xlarge 8 ... 96xlarge 192.
    (The price list says 4 for db.m8id.large and db.r8id.large, whose default is 2 vCPUs
    in the user guide, as every large: 2.) Optimize CPU changes them: DescribeDBInstances
    ProcessorFeatures coreCount x threadsPerCore.
    """
    if instance_class not in RDS_SQLSERVER_HOURLY:
        return None
    family, _, size = instance_class.rpartition('.')
    units = _size_units(size)
    vcpus = 2 * units if units <= 2 else units
    threads = 2 if units <= 2 and family not in _AMD_FAMILIES else 1
    features = {f.get('Name'): f.get('Value') for f in processor_features or () if isinstance(f, dict)}
    if 'coreCount' in features or 'threadsPerCore' in features:
        try:
            cores = int(features.get('coreCount', vcpus // threads))
            threads = int(features.get('threadsPerCore', threads))
        except (TypeError, ValueError):
            return None
        if cores <= 0 or threads <= 0:
            return None
        vcpus = cores * threads
    return int(vcpus)

# Multi-AZ DB cluster ("Multi-AZ (readable standbys)": one writer, two
# readable standbys), MySQL / PostgreSQL on-demand, us-east-1, $/hour for the
# whole cluster (about 2.8x one instance; price list 2026-12-01)
RDS_CLUSTER_HOURLY: dict = {
    'db.c6gd.12xlarge': 11.448, 'db.c6gd.16xlarge': 15.264, 'db.c6gd.2xlarge': 1.908, 'db.c6gd.4xlarge': 3.816,
    'db.c6gd.8xlarge': 7.632, 'db.c6gd.large': 0.477, 'db.c6gd.medium': 0.2385, 'db.c6gd.xlarge': 0.954,
    'db.m5d.12xlarge': 14.04, 'db.m5d.16xlarge': 18.72, 'db.m5d.24xlarge': 28.08, 'db.m5d.2xlarge': 2.34,
    'db.m5d.4xlarge': 4.68, 'db.m5d.8xlarge': 9.36, 'db.m5d.large': 0.585, 'db.m5d.xlarge': 1.17,
    'db.m6gd.12xlarge': 12.528, 'db.m6gd.16xlarge': 16.704, 'db.m6gd.2xlarge': 2.088, 'db.m6gd.4xlarge': 4.176,
    'db.m6gd.8xlarge': 8.352, 'db.m6gd.large': 0.522, 'db.m6gd.xlarge': 1.044, 'db.m6id.12xlarge': 16.142,
    'db.m6id.16xlarge': 21.523, 'db.m6id.24xlarge': 32.284, 'db.m6id.2xlarge': 2.69, 'db.m6id.32xlarge': 43.046,
    'db.m6id.4xlarge': 5.381, 'db.m6id.8xlarge': 10.761, 'db.m6id.large': 0.673, 'db.m6id.xlarge': 1.345,
    'db.m6idn.12xlarge': 21.24, 'db.m6idn.16xlarge': 28.32, 'db.m6idn.24xlarge': 42.48, 'db.m6idn.2xlarge': 3.54,
    'db.m6idn.32xlarge': 56.64, 'db.m6idn.4xlarge': 7.08, 'db.m6idn.8xlarge': 14.16, 'db.m6idn.large': 0.885,
    'db.m6idn.xlarge': 1.77, 'db.m8gd.12xlarge': 14.2272, 'db.m8gd.16xlarge': 18.9696, 'db.m8gd.24xlarge': 28.4544,
    'db.m8gd.2xlarge': 2.3712, 'db.m8gd.48xlarge': 56.9088, 'db.m8gd.4xlarge': 4.7424, 'db.m8gd.8xlarge': 9.4848,
    'db.m8gd.large': 0.5928, 'db.m8gd.xlarge': 1.1856, 'db.r5d.12xlarge': 19.296, 'db.r5d.16xlarge': 25.728,
    'db.r5d.24xlarge': 38.592, 'db.r5d.2xlarge': 3.216, 'db.r5d.4xlarge': 6.432, 'db.r5d.8xlarge': 12.864,
    'db.r5d.large': 0.804, 'db.r5d.xlarge': 1.608, 'db.r6gd.12xlarge': 17.338, 'db.r6gd.16xlarge': 23.117,
    'db.r6gd.2xlarge': 2.89, 'db.r6gd.4xlarge': 5.779, 'db.r6gd.8xlarge': 11.558, 'db.r6gd.large': 0.722,
    'db.r6gd.xlarge': 1.445, 'db.r6id.12xlarge': 21.471, 'db.r6id.16xlarge': 28.628, 'db.r6id.24xlarge': 42.943,
    'db.r6id.2xlarge': 3.579, 'db.r6id.32xlarge': 57.257, 'db.r6id.4xlarge': 7.157, 'db.r6id.8xlarge': 14.314,
    'db.r6id.large': 0.895, 'db.r6id.xlarge': 1.789, 'db.r6idn.12xlarge': 27.912, 'db.r6idn.16xlarge': 37.215,
    'db.r6idn.24xlarge': 55.823, 'db.r6idn.2xlarge': 4.652, 'db.r6idn.32xlarge': 74.431, 'db.r6idn.4xlarge': 9.304,
    'db.r6idn.8xlarge': 18.608, 'db.r6idn.large': 1.163, 'db.r6idn.xlarge': 2.326, 'db.r8gd.12xlarge': 19.656,
    'db.r8gd.16xlarge': 26.208, 'db.r8gd.24xlarge': 39.312, 'db.r8gd.2xlarge': 3.276, 'db.r8gd.48xlarge': 78.624,
    'db.r8gd.4xlarge': 6.552, 'db.r8gd.8xlarge': 13.104, 'db.r8gd.large': 0.819, 'db.r8gd.xlarge': 1.638,
    'db.x2iedn.16xlarge': 91.296, 'db.x2iedn.24xlarge': 136.944, 'db.x2iedn.2xlarge': 11.412, 'db.x2iedn.32xlarge': 182.592,
    'db.x2iedn.4xlarge': 22.824, 'db.x2iedn.8xlarge': 45.648, 'db.x2iedn.xlarge': 5.706,
}

HOURS_PER_MONTH = 730

# EBS storage, $/GB-month. Flat rate shared with the EBS checks
# (ebs/check_orphan_volumes.py), equal to gp2 in us-east-1; gp3 is lower,
# so estimates built on it are an upper bound.
EBS_GB_MONTHLY = 0.10


# Public IPv4 address (in use or not), $0.005/hour since February 2024.
PUBLIC_IPV4_MONTHLY = 3.65

# Load balancer hours, us-east-1 ($/month, 730 h): ALB / NLB $0.0225/h, GWLB $0.0125/h.
LB_MONTHLY = {'application': 16.43, 'network': 16.43, 'gateway': 9.13}
LB_LABEL = {'application': 'ALB', 'network': 'NLB', 'gateway': 'Gateway Load Balancer'}


def is_byoip(address) -> bool:
    """True for an Elastic IP from your own pool (BYOIP): no public IPv4 charge."""
    return (address or {}).get('PublicIpv4Pool') not in (None, 'amazon')


def is_spot(instance) -> bool:
    """True for a Spot instance: its price varies and is far below On-Demand."""
    return (instance or {}).get('InstanceLifecycle') == 'spot'


SPOT_NOTE = " (Spot instance: price varies, On-Demand price not applicable)"


def platform_price_note(instance) -> str:
    """EC2 prices are the Linux rate: say so for Windows, SQL Server, RHEL, SUSE ...

    The licence-included price of these platforms is higher, so the saving
    shown is a lower bound (as RDS's MySQL baseline, engine_price_note).
    """
    platform = str(instance.get('PlatformDetails') or '').strip()
    if not platform or platform.lower() == 'linux/unix' or 'byol' in platform.lower():
        return ''   # BYOL: the licence is not in the AWS price
    return f" (Linux price: the {platform} price is higher)"


# Tags that say a service manages the instance, with what to change for an
# idle, oversized or stopped instance (each manager has its own controls).
# Most specific first: EKS node groups and Beanstalk environments also carry
# the aws:autoscaling:groupName of the group they manage.
_KUBERNETES_ADVICE = {
    'idle': "it places pods on its nodes: adjust the NodePool limits, consolidation or pod requests",
    'oversized': "it picks the instance type: adjust the NodePool requirements or pod requests",
    'stopped': "it manages its nodes: check why this one is stopped",
}
_FLEET_ADVICE = {
    # only a `maintain` fleet can be modified, and only it replaces instances
    'idle': "lower a maintain fleet's target capacity; a one-time fleet does not replace a terminated instance",
    'oversized': "change a maintain fleet's launch template or specification",
    'stopped': lambda instance: (
        "a Spot instance stopped by an interruption restarts when capacity returns"
        if str((instance or {}).get('InstanceLifecycle', '')).lower() == 'spot'
        else "check why it is stopped (a maintain fleet replaces unhealthy instances)"),
}
_MANAGED_TAGS = (
    ('eks:nodegroup-name', 'EKS node group', {
        'idle': "lower the node group's desired size; a terminated node is replaced",
        # the instance types of a node group cannot be updated in place
        'oversized': "use a launch template version or a new node group with a smaller type",
        'stopped': "a stopped node may be in the node group's warm pool, by design"}),
    ('eks:kubernetes-node-pool-name', 'EKS Auto Mode node pool', _KUBERNETES_ADVICE),
    ('karpenter.sh/nodepool', 'Karpenter node pool', _KUBERNETES_ADVICE),
    ('elasticbeanstalk:environment-name', 'Elastic Beanstalk environment', {
        'idle': "lower the environment's instance count; a terminated instance is replaced",
        'oversized': "change the environment's instance type",
        'stopped': "the environment replaces a stopped instance: check why it is stopped"}),
    ('aws:elasticmapreduce:job-flow-id', 'EMR cluster', {
        'idle': "resize the instance group or fleet, or end the cluster",
        # an instance group's type cannot be modified; a fleet's can
        'oversized': "add a smaller instance group, or change the instance fleet's types",
        'stopped': "the cluster manages its instances: check why this one is stopped"}),
    ('aws:ec2spot:fleet-request-id', 'Spot Fleet', _FLEET_ADVICE),
    ('aws:ec2:fleet-id', 'EC2 Fleet', _FLEET_ADVICE),
    ('aws:autoscaling:groupName', 'Auto Scaling group', {
        'idle': "lower its desired capacity; a terminated instance is replaced",
        'oversized': "change its launch template; a resized instance is replaced by the old type",
        'stopped': "a stopped instance may be in its warm pool, by design"}),
)


def managed_by_note(instance, situation: str) -> str:
    """' (managed by Auto Scaling group web: <advice>)' for an instance a
    service manages; '' otherwise. *situation* is 'idle', 'oversized' or
    'stopped' (any other text is used as the advice itself)."""
    tags = {t.get('Key'): t.get('Value') for t in (instance or {}).get('Tags') or [] if isinstance(t, dict)}
    for key, label, advice in _MANAGED_TAGS:
        if tags.get(key):
            text = advice.get(situation, situation)
            if callable(text):
                text = text(instance)
            return f" (managed by {label} {tags[key]}: {text})"
    return ''


def billing_note(instance) -> str:
    """Why an instance's On-Demand price is not what stopping it saves ('' when it is).

    Spot (price varies), Capacity Blocks (prepaid when reserved) and instances
    on a Dedicated Host (the host is billed, not the instance).
    """
    instance = instance or {}
    if is_spot(instance):
        return SPOT_NOTE
    if instance.get('InstanceLifecycle') == 'capacity-block':
        return " (Capacity Block: prepaid when reserved, no On-Demand saving)"
    if (instance.get('Placement') or {}).get('Tenancy') == 'host':
        return " (Dedicated Host: the host is billed, not the instance)"
    return ''


def capacity_reservation_note(instance) -> str:
    """Note for an instance running in a targeted On-Demand Capacity Reservation."""
    reservation = (instance or {}).get('CapacityReservationId')
    if not reservation or (instance or {}).get('InstanceLifecycle') == 'capacity-block':
        return ''   # a Capacity Block cannot be cancelled or modified: its own note says so
    return (f" (Capacity Reservation {reservation}: billed whether used or not —"
            " cancel or modify the reservation too)")


ACCELERATED_NOTE = "GPU/accelerator use not measured (CPU only): check the accelerators before stopping it"



# Bare `.metal` = the family's largest size, in 'large' units (24xlarge = 48).
# A family missing here prices its metal as unknown, never as a small size.
_METAL_UNITS = {
    'u-6tb1': 224,   # u-6tb1.metal = u-6tb1.112xlarge (448 vCPU): the next one is 56xlarge

    'm5': 48, 'm5d': 48, 'c5': 48, 'c5d': 48, 'r5': 48, 'r5d': 48, 'r5b': 48, 'm5n': 48, 'r5n': 48,
    'c5n': 36, 'z1d': 24, 'm5zn': 24, 'i3': 32, 'i3en': 48, 'i4i': 64,
    'm6i': 64, 'c6i': 64, 'r6i': 64, 'm6id': 64, 'c6id': 64, 'r6id': 64, 'c6in': 64, 'm6in': 64, 'r6in': 64,
    'm6a': 96, 'c6a': 96, 'r6a': 96,
    'm6g': 32, 'c6g': 32, 'r6g': 32, 'm6gd': 32, 'c6gd': 32, 'r6gd': 32, 'c6gn': 32,
    'm7g': 32, 'c7g': 32, 'r7g': 32, 'm7gd': 32, 'c7gd': 32, 'r7gd': 32,
    'm8g': 96, 'c8g': 96, 'r8g': 96,
    'm5dn': 48, 'r5dn': 48, 'm6idn': 64, 'r6idn': 64, 'x2gd': 32, 'x2idn': 64, 'x2iedn': 64, 'x2iezn': 24,
    'c7gn': 32, 'a1': 8,   # a1.metal = a1.4xlarge (16 vCPU): the next one is 2xlarge
}


def _family_monthly(table: dict, family: str, size: str, family_of) -> float:
    """Scale a known sibling of *family* to *size* (prices are linear in size)."""
    target = _size_units(size)
    if target is None and size == 'metal':
        target = _METAL_UNITS.get(family.split('.')[-1])
    if target is None:
        return 0.0  # unknown size: "price unknown", not the price of another size
    for known_type, known_price in table.items():
        if family_of(known_type) == family:
            known_units = _size_units(known_type.rsplit('.', 1)[1])
            if known_units:
                return round(known_price / known_units * target * HOURS_PER_MONTH, 2)
    return 0.0


# Sizes of a family, smallest first. Most families double from large up to
# 8xlarge, then 12 / 16 / 24 / 32 / 48xlarge; some have odd steps.
_LADDER = ('nano', 'micro', 'small', 'medium', 'large', 'xlarge', '2xlarge', '4xlarge', '8xlarge',
           '12xlarge', '16xlarge', '24xlarge', '32xlarge', '48xlarge')
_NO_32X = ('large', 'xlarge', '2xlarge', '4xlarge', '8xlarge', '12xlarge', '16xlarge', '24xlarge', '48xlarge')
_ODD_LADDERS = {
    # 48xlarge without 32xlarge
    'm7i': _NO_32X, 'c7i': _NO_32X, 'r7i': _NO_32X,
    'm8g': ('medium',) + _NO_32X, 'c8g': ('medium',) + _NO_32X, 'r8g': ('medium',) + _NO_32X,
    'm8a': ('medium',) + _NO_32X, 'c8a': ('medium',) + _NO_32X, 'r8a': ('medium',) + _NO_32X,
    'x8g': ('medium',) + _NO_32X, 'r8gd': ('medium',) + _NO_32X,
    'm8gd': ('medium',) + _NO_32X, 'c8gd': ('medium',) + _NO_32X,
    'm8gn': ('medium',) + _NO_32X, 'c8gn': ('medium',) + _NO_32X, 'r8gn': ('medium',) + _NO_32X,
    'm8gb': ('medium',) + _NO_32X, 'c8gb': ('medium',) + _NO_32X, 'r8gb': ('medium',) + _NO_32X,
    'i8g': _NO_32X, 'i7i': _NO_32X, 'i9g': _NO_32X,
    'u-6tb1': ('56xlarge', '112xlarge'),
    'x9g': ('medium', 'large', 'xlarge', '2xlarge', '4xlarge', '12xlarge', '24xlarge', '48xlarge'),
    'x9gd': ('medium', 'large', 'xlarge', '2xlarge', '4xlarge', '12xlarge', '24xlarge', '48xlarge'),
    # RDS db.x2m: no 12xlarge
    'x2m': ('xlarge', '2xlarge', '4xlarge', '8xlarge', '16xlarge', '24xlarge', '32xlarge'),
    'x8aedz': ('large', 'xlarge', '3xlarge', '6xlarge', '12xlarge', '24xlarge'),
    'c1': ('medium', 'xlarge'), 't1': ('micro',),
    'm8azn': ('medium', 'large', 'xlarge', '3xlarge', '6xlarge', '12xlarge', '24xlarge'),
    'm9g': ('medium',) + _NO_32X, 'c9g': ('medium',) + _NO_32X, 'r9g': ('medium',) + _NO_32X,
    'm9gd': ('medium',) + _NO_32X, 'c9gd': ('medium',) + _NO_32X, 'r9gd': ('medium',) + _NO_32X,
    'x8i': ('large', 'xlarge', '2xlarge', '4xlarge', '8xlarge', '12xlarge', '16xlarge', '24xlarge', '32xlarge',
            '48xlarge', '64xlarge', '96xlarge'),
    # no 12xlarge
    'i3': ('large', 'xlarge', '2xlarge', '4xlarge', '8xlarge', '16xlarge'),
    'i4g': ('large', 'xlarge', '2xlarge', '4xlarge', '8xlarge', '16xlarge'),
    'im4gn': ('large', 'xlarge', '2xlarge', '4xlarge', '8xlarge', '16xlarge'),
    'i7ie': ('large', 'xlarge', '2xlarge', '3xlarge', '6xlarge', '12xlarge', '18xlarge', '24xlarge', '48xlarge'),
    'i8ge': ('large', 'xlarge', '2xlarge', '3xlarge', '6xlarge', '12xlarge', '18xlarge', '24xlarge', '48xlarge'),
    'i9ge': ('large', 'xlarge', '2xlarge', '3xlarge', '6xlarge', '12xlarge', '18xlarge', '24xlarge', '48xlarge'),
    'r4': ('large', 'xlarge', '2xlarge', '4xlarge', '8xlarge', '16xlarge'),
    'm4': ('large', 'xlarge', '2xlarge', '4xlarge', '10xlarge', '16xlarge'),
    'i3en': ('large', 'xlarge', '2xlarge', '3xlarge', '6xlarge', '12xlarge', '24xlarge'),
    'x1': ('16xlarge', '32xlarge'),
    'x1e': ('xlarge', '2xlarge', '4xlarge', '8xlarge', '16xlarge', '32xlarge'),
    'x2iedn': ('xlarge', '2xlarge', '4xlarge', '8xlarge', '16xlarge', '24xlarge', '32xlarge'),
    'x2idn': ('16xlarge', '24xlarge', '32xlarge'),
    'h1': ('2xlarge', '4xlarge', '8xlarge', '16xlarge'),
    'd2': ('xlarge', '2xlarge', '4xlarge', '8xlarge'),
    'd3': ('xlarge', '2xlarge', '4xlarge', '8xlarge'),
    'd3en': ('xlarge', '2xlarge', '4xlarge', '6xlarge', '8xlarge', '12xlarge'),
    'r7iz': ('large', 'xlarge', '2xlarge', '4xlarge', '8xlarge', '12xlarge', '16xlarge', '32xlarge'),
    'c5': ('large', 'xlarge', '2xlarge', '4xlarge', '9xlarge', '12xlarge', '18xlarge', '24xlarge'),
    'c5d': ('large', 'xlarge', '2xlarge', '4xlarge', '9xlarge', '12xlarge', '18xlarge', '24xlarge'),
    'c5n': ('large', 'xlarge', '2xlarge', '4xlarge', '9xlarge', '18xlarge'),
    'c4': ('large', 'xlarge', '2xlarge', '4xlarge', '8xlarge'),
    'z1d': ('large', 'xlarge', '2xlarge', '3xlarge', '6xlarge', '12xlarge'),
    'm5zn': ('large', 'xlarge', '2xlarge', '3xlarge', '6xlarge', '12xlarge'),
    'x2iezn': ('2xlarge', '4xlarge', '6xlarge', '8xlarge', '12xlarge'),
}


def next_smaller_size(instance_type: str):
    """The next smaller size of the type's family ('m5.12xlarge' for m5.16xlarge), or None."""
    family, _, size = str(instance_type).rpartition('.')
    bare = family.split('.')[-1]
    ladder = _ODD_LADDERS.get(bare, _LADDER)
    units = _size_units(size)
    if units is None and size == 'metal':
        units = _METAL_UNITS.get(bare)   # m5.metal = m5.24xlarge: the next one is 16xlarge
    if units is None:
        return None
    smaller = [s for s in ladder if (_size_units(s) or 0) < units]
    return f"{family}.{smaller[-1]}" if smaller else None


def downsize(instance_type: str, monthly):
    """(monthly saving, target type) of moving to the next smaller size.

    The difference of the two prices: from 12xlarge up the next size saves 25-33%,
    not 50%. (0, target) when a price is unknown.
    """
    target = next_smaller_size(instance_type)
    current = monthly(instance_type)
    if not target or not current:
        return 0.0, target
    smaller = monthly(target)
    return (round(current - smaller, 2) if smaller else 0.0), target


# Burstable sizes: size -> (vCPUs, baseline CPU % per vCPU). EC2 User Guide, "Key
# concepts for burstable performance instances" (credit table); RDS db.t2 / db.t3 /
# db.t4g classes have the same vCPUs and run in Unlimited mode.
_T3_BURST = {'nano': (2, 5), 'micro': (2, 10), 'small': (2, 20), 'medium': (2, 20),
             'large': (2, 30), 'xlarge': (4, 40), '2xlarge': (8, 40)}
_T2_BURST = {'nano': (1, 5), 'micro': (1, 10), 'small': (1, 20), 'medium': (2, 20),
             'large': (2, 30), 'xlarge': (4, 22.5), '2xlarge': (8, 17)}
_T8_BURST = {size: _T3_BURST[size] for size in ('nano', 'micro', 'small', 'medium')}   # no large and up
_BURSTABLE = {'t2': _T2_BURST, 't3': _T3_BURST, 't3a': _T3_BURST, 't4g': _T3_BURST,
              't8i': _T8_BURST, 't9g': _T8_BURST}


def fits_burst_baseline(instance_type: str, target, avg_cpu: float) -> bool:
    """False when a burstable instance averaging *avg_cpu* % (CloudWatch, the
    instance's vCPUs together) would run above the CPU baseline of the smaller
    *target*: avg_cpu x vCPUs / vCPUs of target > baseline of target. Unlimited
    mode bills the surplus credits (EC2 $0.05 / vCPU-hour for T2 / T3, RDS
    $0.075), standard mode throttles to the baseline. True for every other family."""
    family, _, size = str(instance_type).rpartition('.')
    table = _BURSTABLE.get(family.split('.')[-1])
    target_size = str(target or '').rpartition('.')[2]
    if not table or size not in table or target_size not in table:
        return True
    vcpus = table[size][0]
    target_vcpus, baseline = table[target_size]
    return avg_cpu * vcpus <= baseline * target_vcpus


# Families the letter rule gets wrong: AMD 7th/8th-gen and a1 start at medium,
# Graviton storage families at large.
_SMALLEST_EXCEPTIONS = {'m7a': 'medium', 'c7a': 'medium', 'r7a': 'medium', 'm8a': 'medium', 'a1': 'medium',
                        'c8a': 'medium', 'r8a': 'medium',
                        'i4g': 'large', 'im4gn': 'large', 'i8g': 'large', 'i8ge': 'large', 'i7ie': 'large',
                        'i9g': 'large', 'i9ge': 'large', 'x2m': 'xlarge', 'u-6tb1': '56xlarge',
                        # storage / memory families without small sizes
                        'd2': 'xlarge', 'd3': 'xlarge', 'd3en': 'xlarge', 'x1e': 'xlarge', 'x2iedn': 'xlarge',
                        'h1': '2xlarge', 'x2iezn': '2xlarge', 'x1': '16xlarge', 'x2idn': '16xlarge',
                        # previous-generation families
                        'm2': 'xlarge', 'i2': 'xlarge', 'cr1': '8xlarge', 'hs1': '8xlarge',
                        'c1': 'medium', 't1': 'micro', 'm3': 'medium', 'm1': 'small', 'm8azn': 'medium',
                        'm9g': 'medium', 'c9g': 'medium', 'r9g': 'medium', 'm9gd': 'medium', 'c9gd': 'medium',
                        'r9gd': 'medium'}


def smallest_size(family: str) -> str:
    """Smallest size of an EC2 instance family.

    Burstable families (t2, t3, t4g ...) start at nano, Graviton families
    (m6g, c7g, r7g ...) at medium, the x86 families (m5, c6i, r7a ...) at large.
    Used to avoid recommending a downsize that does not exist.
    """
    bare = str(family).split('.')[-1]
    if bare in _SMALLEST_EXCEPTIONS:
        return _SMALLEST_EXCEPTIONS[bare]
    if bare.startswith('t'):
        return 'nano'
    generation = bare.lstrip('abcdefghijklmnopqrstuvwxyz')
    return 'medium' if 'g' in generation else 'large'


# Families with a single size (Mac, High Memory u-*, u7i-*, u8inh-*, HPC):
# nothing to downsize to.
_SINGLE_SIZE = re.compile(r'(?:db\.)?(?:mac|hpc|u\d*[a-z]*-(?!6tb1)|u7)')   # u-6tb1: 56 and 112xlarge


def is_smallest_size(instance_type: str) -> bool:
    """True when no smaller size exists in the instance's family."""
    family, _, size = str(instance_type).rpartition('.')
    if _SINGLE_SIZE.match(family):
        return True
    units, smallest = _size_units(size), _size_units(smallest_size(family))
    return units is not None and smallest is not None and units <= smallest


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
    if size_gb >= GP2_LARGE_FROM_GB:
        # gp2 delivers 250 MiB/s there; gp3 includes 125, the rest is billed.
        gp3 += (GP2_LARGE_THROUGHPUT - 125) * GP3_THROUGHPUT_MONTHLY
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
    if len(parts) == 2 and not is_accelerated(instance_type):
        return _family_monthly(EC2_HOURLY, parts[0], parts[1], lambda t: t.split('.')[0])
    return 0.0  # unknown: callers say "price unknown" rather than claim $0


_NAMED_SIZES = {'nano': 1 / 16, 'micro': 1 / 8, 'small': 1 / 4, 'medium': 1 / 2,
                'large': 1, 'xlarge': 2}


def _size_units(size: str):
    """Size in 'large' units (xlarge=2, 4xlarge=8, metal-24xl=48), or None (bare metal...)."""
    if size in _NAMED_SIZES:
        return _NAMED_SIZES[size]
    if size.endswith('xlarge') and size[:-6].isdigit():
        return int(size[:-6]) * 2
    if size.startswith('metal-') and size.endswith('xl') and size[6:-2].isdigit():
        return int(size[6:-2]) * 2
    return None


# EBS $/GB-month by volume type (us-east-1 list prices). Provisioned IOPS and
# throughput on gp3/io1/io2 are billed on top and added by ebs_volume_monthly.
EBS_GB_MONTHLY_BY_TYPE = {
    'gp2': 0.10, 'gp3': 0.08, 'io1': 0.125, 'io2': 0.125,
    'st1': 0.045, 'sc1': 0.015, 'standard': 0.05,
}
EBS_PIOPS_MONTHLY = 0.065          # io1/io2 $/provisioned IOPS-month (first tier)
# io2 (and io2a) tiers: up to 32,000 IOPS, 32,001-64,000, above 64,000 (io1 is
# flat). The price list bills the third at $0.03185 (EBS:VolumeP-IOPS.io2.tier3;
# the pricing page rounds it to $0.032).
IO2_IOPS_TIERS = ((32000, 0.065), (32000, 0.0455), (float('inf'), 0.03185))
GP2_LARGE_THROUGHPUT = 250         # MiB/s delivered by gp2 volumes of 334 GiB and more
GP2_LARGE_FROM_GB = 334
GP3_IOPS_MONTHLY = 0.005           # above the 3000 free baseline
GP3_THROUGHPUT_MONTHLY = 0.040     # $/MBps-month above the 125 MBps baseline
SNAPSHOT_GB_MONTHLY = 0.05
SNAPSHOT_ARCHIVE_GB_MONTHLY = 0.0125   # EBS Snapshots Archive tier

# Multi-AZ volumes (MultiAvailabilityZoneConfiguration 'multi-az-1', gp3 and io2
# only): price list EBS:VolumeUsage.MULTI_AZ_1.*, VolumeP-IOPS.MULTI_AZ_1.* and
# VolumeP-Throughput.MULTI_AZ_1.gp3. gp3 keeps its free 3,000 IOPS and 125 MB/s;
# io2 IOPS are tiered as single-AZ io2 (pricing page, examples 16 and 17).
EBS_MULTI_AZ_GB_MONTHLY = {'gp3': 0.16, 'io2': 0.25}
GP3_MULTI_AZ_IOPS_MONTHLY = 0.010
GP3_MULTI_AZ_THROUGHPUT_MONTHLY = 0.080
IO2_MULTI_AZ_IOPS_TIERS = ((32000, 0.13), (32000, 0.091), (float('inf'), 0.0637))
# EBS Adaptive volumes (gp3a, io2a) are billed for the storage they hold (price
# list EBS:VolumeConsumedUsage: gp3a $0.08 / GB-month, $0.06 above 500 GB; io2a
# $0.125, $0.09 above 500 GB), not their provisioned size. DescribeVolumes gives
# only the provisioned size (the used storage is the CloudWatch metric
# VolumeConsumedBytes): that part is left out and adaptive_storage_note says so.
# gp3a has no free baseline: every provisioned IOPS and MiB/s is billed
# (EBS:VolumeP-IOPS.gp3a, VolumeP-Throughput.gp3a); io2a IOPS are tiered as io2.
# EBS User Guide, "Amazon EBS General Purpose SSD volumes" and "Provisioned IOPS
# SSD volumes" (gp3a: at least 1,000 IOPS and 125 MiB/s).
ADAPTIVE_EBS_TYPES = ('gp3a', 'io2a')
GP3A_IOPS_MONTHLY = 0.005
GP3A_THROUGHPUT_MONTHLY = 0.040


def ebs_monthly(size_gb: float) -> float:
    """Return the monthly storage cost of an EBS volume of size_gb."""
    return round(size_gb * EBS_GB_MONTHLY, 2)


def is_multi_az_volume(volume) -> bool:
    """True for a Multi-AZ EBS volume (botocore 1.44.16+ reads the field; older
    versions drop it: the volume is then priced single-AZ, a lower bound)."""
    config = (volume or {}).get('MultiAvailabilityZoneConfiguration') or {}
    return config.get('ConfigurationType') == 'multi-az-1'


def ebs_volume_monthly(volume: dict) -> float:
    """Monthly cost of an EBS volume from its describe_volumes entry.

    Uses the per-type storage price plus provisioned IOPS (io1/io2) or the
    IOPS/throughput above the gp3 baseline, at the Multi-AZ prices for a
    Multi-AZ volume. Adaptive volumes (gp3a, io2a): their provisioned IOPS and
    throughput only (adaptive_storage_note). Unknown types fall back to gp2.
    """
    vtype = volume.get('VolumeType', 'gp2')
    size = volume.get('Size', 0) or 0
    iops = volume.get('Iops') or 0
    throughput = volume.get('Throughput') or 125
    if vtype == 'gp3a':
        return round(iops * GP3A_IOPS_MONTHLY + throughput * GP3A_THROUGHPUT_MONTHLY, 2)
    if vtype == 'io2a':
        return round(_tiered(iops, IO2_IOPS_TIERS), 2)
    if is_multi_az_volume(volume) and vtype in EBS_MULTI_AZ_GB_MONTHLY:
        cost = size * EBS_MULTI_AZ_GB_MONTHLY[vtype]
        if vtype == 'io2':
            cost += _tiered(iops, IO2_MULTI_AZ_IOPS_TIERS)
        else:
            cost += max(iops - 3000, 0) * GP3_MULTI_AZ_IOPS_MONTHLY
            cost += max(throughput - 125, 0) * GP3_MULTI_AZ_THROUGHPUT_MONTHLY
        return round(cost, 2)
    cost = size * EBS_GB_MONTHLY_BY_TYPE.get(vtype, EBS_GB_MONTHLY)
    if vtype == 'io2':
        cost += _tiered(iops, IO2_IOPS_TIERS)
    elif vtype == 'io1':
        cost += iops * EBS_PIOPS_MONTHLY
    elif vtype == 'gp3':
        cost += max(iops - 3000, 0) * GP3_IOPS_MONTHLY
        cost += max(throughput - 125, 0) * GP3_THROUGHPUT_MONTHLY
    return round(cost, 2)


def adaptive_storage_note(volume) -> str:
    """What ebs_volume_monthly leaves out of an Adaptive volume ('' for the others)."""
    vtype = (volume or {}).get('VolumeType')
    if vtype not in ADAPTIVE_EBS_TYPES:
        return ''
    return (f"{vtype} Adaptive volume: the data it holds is billed too, not included"
            " (DescribeVolumes gives only its provisioned size)")


def _tiered(iops: float, tiers) -> float:
    """Provisioned IOPS billed per tier ((IOPS in the tier, $/IOPS-month), ...)."""
    cost, remaining = 0.0, iops or 0
    for tier, price in tiers:
        billed = min(remaining, tier)
        cost += billed * price
        remaining -= billed
        if remaining <= 0:
            break
    return cost


def engine_price_note(engine, license_model=None, instance_class=None, processor_features=None) -> str:
    """Say when rds_monthly's price is not the engine's own: the MySQL baseline of
    Aurora, RDS Custom, licence-included SQL Server on the families whose licence is in
    the price (1.2 to 8x the MySQL price) and any other engine / licence model without
    prices of its own; the licence fees per vCPU of SQL Server on the other families
    (*instance_class*'s) when its vCPUs are unknown (*processor_features*, sqlserver_vcpus);
    the Db2 licence bought through AWS Marketplace, billed on top of Db2's price.

    *license_model* is the instance's LicenseModel. RDS for PostgreSQL, Db2, Oracle
    (bring-your-own-license, Standard Edition 2 licence-included), SQL Server Developer
    Edition and bring-your-own-media have their own prices (rds_monthly): no note.
    RDS Custom for SQL Server is licence-included or bring-your-own-media; RDS Custom
    for Oracle is BYOL only.
    """
    engine = str(engine or '').strip().lower()
    model = str(license_model or '').strip().lower()
    if engine.startswith('aurora'):
        # Aurora instances cost more than RDS ones (I/O-Optimized even more)
        return " (MySQL baseline price: the Aurora price is higher, I/O-Optimized more)"
    if engine.startswith('db2'):
        # Db2 through AWS Marketplace: "two charges", the licence and RDS.
        return '' if model == 'bring-your-own-license' else " (the Db2 Marketplace licence is billed on top)"
    if engine.startswith('custom-oracle'):
        # RDS Custom for Oracle (BYOL): 7% below to 20% above the MySQL price (price list)
        return " (MySQL baseline price: the RDS Custom for Oracle price differs)"
    table = _rds_table(engine, model, instance_class)
    if _sqlserver_fees(instance_class, engine, model, processor_features) is None:
        # "Unbundled Licensing": fees per vCPU, the vCPUs unknown
        return " (licence fees per vCPU not included: vCPU count unknown)"
    if table is not RDS_HOURLY or not engine.startswith(('sqlserver', 'oracle', 'custom-sqlserver')):
        return ''   # the engine's own price (MySQL, MariaDB, PostgreSQL, Oracle BYOL ...)
    # Every engine priced at the MySQL rate says so, whatever its licence model: SQL Server
    # Developer Edition (bring-your-own-license) was priced so without a word.
    if model in ('', 'license-included'):
        # licence-included SQL Server (older families) and Oracle, RDS Custom for SQL Server
        return " (MySQL baseline price: this engine's licence-included price is usually higher)"
    # RDS Custom for SQL Server bring-your-own-media, a licence model the engine does not
    # offer ...: another price, above or below
    return " (MySQL baseline price: this engine's price differs)"


def rds_cluster_monthly(instance_class: str) -> float:
    """Monthly on-demand cost of a whole Multi-AZ DB cluster of *instance_class*
    (one writer, two readable standbys), 0.0 when the class is not listed."""
    hourly = RDS_CLUSTER_HOURLY.get(instance_class)
    return round(hourly * HOURS_PER_MONTH, 2) if hourly else 0.0


def _rds_table(engine, license_model, instance_class=None) -> dict:
    """The Single-AZ price table of an RDS engine (and LicenseModel, and the instance
    class for licence-included SQL Server)."""
    engine = str(engine or '').strip().lower()
    model = str(license_model or '').strip().lower()
    if engine == 'postgres':
        return _RDS_POSTGRES_ALL
    if engine == 'db2-ae':
        return _RDS_DB2_AE_ALL
    if engine.startswith('db2'):
        return _RDS_POSTGRES_ALL   # Db2 Standard Edition: PostgreSQL's prices
    if engine.startswith('oracle'):
        if model == 'bring-your-own-license':
            return RDS_ORACLE_BYOL_HOURLY
        if engine.startswith('oracle-se2') and model in ('', 'license-included'):
            return RDS_ORACLE_SE2_LI_HOURLY
        return RDS_HOURLY
    # SQL Server Developer Edition, created with bring-your-own-license (RDS User Guide,
    # "Creating an RDS for SQL Server Developer Edition DB instance"): its own prices
    if engine == 'sqlserver-dev-ee':
        return _RDS_SQLSERVER_DEV_EE_ALL
    if engine == 'sqlserver-dev-se':
        return RDS_SQLSERVER_HOURLY
    if engine in _SQLSERVER_EDITIONS:
        if model == 'bring-your-own-media':
            return RDS_SQLSERVER_HOURLY
        if model in ('', 'license-included') and str(instance_class or '').rpartition('.')[0] in _SQLSERVER_UNBUNDLED:
            return RDS_SQLSERVER_HOURLY   # the instance price: the licence is billed apart
    return RDS_HOURLY


def _sqlserver_fees(instance_class, engine, license_model, processor_features=None):
    """$/hour of the licence fees billed per vCPU on top of an RDS for SQL Server instance
    price (unbundled families): (on each instance, on the active instance only), (0, 0)
    when there are none, None when the vCPUs are unknown."""
    engine = str(engine or '').strip().lower()
    model = str(license_model or '').strip().lower()
    if (str(instance_class or '').rpartition('.')[0] not in _SQLSERVER_UNBUNDLED
            or _rds_table(engine, model, instance_class) not in (RDS_SQLSERVER_HOURLY, _RDS_SQLSERVER_DEV_EE_ALL)):
        return 0.0, 0.0
    vcpus = sqlserver_vcpus(instance_class, processor_features)
    if vcpus is None:
        return None
    licence = SQLSERVER_LICENCE_VCPU_HOURLY.get(engine, 0.0) if model in ('', 'license-included') else 0.0
    return SQLSERVER_WINDOWS_VCPU_HOURLY * vcpus, licence * max(vcpus, _SQLSERVER_LICENCE_MIN_VCPUS)


def _rds_instance_monthly(instance_class, engine, license_model) -> float:
    table = _rds_table(engine, license_model, instance_class)
    hourly = table.get(instance_class)
    if hourly:
        return round(hourly * HOURS_PER_MONTH, 2)
    family, _, size = str(instance_class).rpartition('.')  # db.r6i.4xlarge -> db.r6i, 4xlarge
    if family:
        return _family_monthly(table, family, size, lambda t: t.rsplit('.', 1)[0])
    return 0.0


def rds_monthly(instance_class: str, engine=None, license_model=None, processor_features=None,
                multi_az=False) -> float:
    """Return the monthly on-demand cost for an RDS instance class (Single-AZ).

    RDS for PostgreSQL (*engine* 'postgres'), Db2, Oracle bring-your-own-license
    (*license_model*) and Standard Edition 2 licence-included, SQL Server Developer
    Edition, bring-your-own-media and licence-included on the families whose licence is
    billed apart (with its licence fees per vCPU: *processor_features*, the instance's
    ProcessorFeatures, give its vCPUs) at their own prices, every other engine at the MySQL
    ones (MariaDB costs the same; engine_price_note says when the engine's price differs).
    *multi_az*: both instances of a Multi-AZ deployment (twice the instance price, SQL
    Server's licence fees once).
    """
    single = _rds_instance_monthly(instance_class, engine, license_model)
    # (no fee without a price: the vCPUs are known for the priced classes only)
    each, active = _sqlserver_fees(instance_class, engine, license_model, processor_features) or (0.0, 0.0)
    single = round(single + round((each + active) * HOURS_PER_MONTH, 2), 2)
    if not multi_az:
        return single
    return round(2 * single - round((each + active) * HOURS_PER_MONTH, 2), 2)


def standby_windows_monthly(instance_class, engine=None, license_model=None, processor_features=None) -> float:
    """The Windows licence fee of one SQL Server instance of the unbundled families, $/month
    (0.0 when there is none or it is unknown): what a Multi-AZ standby would add if billed."""
    fees = _sqlserver_fees(instance_class, engine, license_model, processor_features)
    return round(fees[0] * HOURS_PER_MONTH, 2) if fees else 0.0


def standby_windows_note(amount, lower=False) -> str:
    """The standby's Windows licence fee, not counted (rds_monthly), when it is one (*lower*:
    how much less it would be on a smaller class)."""
    if amount <= 0:
        return ''
    return f" (the standby's Windows licence fee, ${amount:.2f}/mo {'lower ' if lower else ''}if billed, not included)"


def sqlserver_max_vcpus(instance_class):
    """The most vCPUs Optimize CPU gives an RDS for SQL Server class of the unbundled
    families: its default, but twice it on AMD from 2xlarge (half the cores disabled by
    default, all of them can be enabled: "DB instance classes that support Optimize CPU")."""
    vcpus = sqlserver_vcpus(instance_class)
    if vcpus is None:
        return None
    family, _, size = instance_class.rpartition('.')
    return 2 * vcpus if family in _AMD_FAMILIES and _size_units(size) > 2 else vcpus


# processor features whose vCPUs are unknown (sqlserver_vcpus): no licence fee priced
_UNKNOWN_VCPUS = [{'Name': 'coreCount', 'Value': 'unknown'}]


def _sqlserver_core_counts(instance_class):
    """(threads per core, the valid core counts) of an RDS for SQL Server class of the
    unbundled families, per the RDS User Guide's "DB instance classes that support Optimize
    CPU": every count up to the most, but for the larger db.m8i / db.m8id / db.r8i / db.r8id
    (steps of 2 from 4, 3 from 6, 6 from 12), db.m7i / db.r7i.48xlarge (2 from 4) and AMD from
    4xlarge (all up to a few, then steps)."""
    family, _, size = instance_class.rpartition('.')
    bare = family.split('.')[-1]
    threads = 2 if _size_units(size) <= 2 and family not in _AMD_FAMILIES else 1
    cores = sqlserver_max_vcpus(instance_class) // threads
    steps = {('m8a', '4xlarge'): (2, 4, 2), ('m8a', '8xlarge'): (4, 8, 4), ('m8a', '12xlarge'): (6, 12, 6),
             ('m8a', '16xlarge'): (8, 16, 8)}
    for intel in ('m8i', 'm8id', 'r8i', 'r8id'):
        steps.update({(intel, '24xlarge'): (0, 4, 2), (intel, '32xlarge'): (0, 4, 2), (intel, '48xlarge'): (0, 6, 3),
                      (intel, '96xlarge'): (0, 12, 6)})
    steps.update({('m7i', '48xlarge'): (0, 4, 2), ('r7i', '48xlarge'): (0, 4, 2)})
    step = steps.get(('m8a' if bare == 'r8a' else bare, size))
    if step is None:
        return threads, list(range(1, cores + 1))
    upto, first, every = step
    return threads, list(range(1, upto + 1)) + list(range(first, cores + 1, every))


def downsized_processor_features(instance_class, target, processor_features):
    """The processor features to price *target* with, the smaller class rds-002 suggests for
    *instance_class*, so that it never carries more licence fees than the instance:
    - the instance has its own (Optimize CPU): as many vCPUs as it has, up to what *target*
      allows, rounded up to a core count *target* offers;
    - the instance's vCPUs are unknown (unreadable features, a class not in the price list
      of the unbundled families): the target's too, both priced without the fees (the note
      says so);
    - else None: the target's defaults (fewer or as many vCPUs as the instance's defaults)."""
    known = instance_class in RDS_SQLSERVER_HOURLY
    if not processor_features:
        unbundled = str(instance_class or '').rpartition('.')[0] in _SQLSERVER_UNBUNDLED
        return _UNKNOWN_VCPUS if unbundled and not known else None
    current = sqlserver_vcpus(instance_class, processor_features)
    if current is None:
        return _UNKNOWN_VCPUS
    most = sqlserver_max_vcpus(target)
    if most is None:
        return None
    # rounded up to a core count the target offers (db.m8a.12xlarge: 1 to 6, then 12, 18 ...):
    # never fewer vCPUs, so never fewer licence fees, than it would have
    threads, cores = _sqlserver_core_counts(target)
    count = next(c for c in cores if c * threads >= min(current, most))
    return [{'Name': 'coreCount', 'Value': str(count)}, {'Name': 'threadsPerCore', 'Value': str(threads)}]


def rds_standby_monthly(instance_class: str, engine=None, license_model=None, processor_features=None) -> float:
    """What the standby of a Multi-AZ DB instance costs: one instance, without SQL Server's
    licence fees, counted for the active instance only (rds_monthly)."""
    return round(rds_monthly(instance_class, engine, license_model, processor_features, multi_az=True)
                 - rds_monthly(instance_class, engine, license_model, processor_features), 2)
