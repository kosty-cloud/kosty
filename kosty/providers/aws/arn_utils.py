"""ARNs for findings whose check did not set one (exclude.arns must match them)."""

import functools
import re

# EC2 resource id prefix -> ARN resource type
_EC2_TYPES = (('i-', 'instance'), ('vol-', 'volume'), ('snap-', 'snapshot'), ('sg-', 'security-group'),
              ('ami-', 'image'), ('eipalloc-', 'elastic-ip'), ('nat-', 'natgateway'), ('vpc-', 'vpc'),
              ('subnet-', 'subnet'), ('eni-', 'network-interface'), ('lt-', 'launch-template'))


_S3_ACCOUNT_RESOURCES = frozenset({'account-public-access-block'})


@functools.lru_cache(maxsize=1)
def _partitions_data() -> dict:
    """botocore's partitions.json: each partition's region list and regionRegex, which its endpoint
    rulesets match a region against (botocore.endpoint_provider), read once."""
    from botocore.loaders import create_loader
    return create_loader().load_data('partitions')


@functools.lru_cache(maxsize=256)
def _partition_name(region: str) -> str:
    from botocore.endpoint_provider import RuleSetStandardLibrary
    return str(RuleSetStandardLibrary(_partitions_data()).aws_partition(region)['name'])


def partition_of(region: str) -> str:
    """The partition of *region* as botocore resolves it (aws.partition of its endpoint rulesets: a
    partition's region list, then its regionRegex, else aws): aws-cn, aws-us-gov, the iso partitions
    (us-iso-*, us-isob-*, eu-isoe-*, us-isof-*), aws-eusc (eusc-de-east-1) ... The cn- / us-gov-
    prefixes alone gave `aws` to the iso and eusc regions: wrong ARNs, which exclude.arns did not
    match (lot 191)."""
    return _partition_name(str(region or ''))


def is_partition_region(region: str) -> bool:
    """True when *region*, a region name of letters (<area>-[<qualifier>-]<direction>-<n>, the area of
    any length, at most two digits), matches the regionRegex of one of botocore's partitions (aws-eusc's
    matches `eusc-de-east-1`). The aws partition's `\\w+` / `\\d+` alone accepted typos the documented
    format refuses (`us-east1-1`, `us-1-1`, `eu-central-100`: review of lot 191)."""
    if not isinstance(region, str) or not re.fullmatch(r'[a-z]+(-[a-z]+)+-\d{1,2}', region):
        return False
    return any(re.fullmatch(partition['regionRegex'], region) for partition in _partitions_data()['partitions'])


def derived_arn(finding) -> str:
    """The ARN of an S3 bucket or an EC2 resource of *finding*, '' when unknown.

    docs/CONFIGURATION.md shows `exclude.arns` on S3 buckets and EC2 resources:
    their checks did not set `arn`, so those exclusions never matched.
    """
    service = str(getattr(finding, 'service', '') or '').lower()
    resource = str(getattr(finding, 'resource_id', '') or '')
    region = str(getattr(finding, 'region', '') or '')
    account = str(getattr(finding, 'account_id', '') or '')
    if not resource or resource.startswith('arn:'):
        return resource if resource.startswith('arn:') else ''
    partition = partition_of(region)
    if service == 's3':
        # account-level findings (s3-013 "account-public-access-block") are no bucket
        return '' if resource in _S3_ACCOUNT_RESOURCES else f"arn:{partition}:s3:::{resource}"
    if service in ('ec2', 'ebs', 'eip', 'nat', 'snapshots', 'sg', 'vpc') and account and region not in ('', 'global'):
        for prefix, kind in _EC2_TYPES:
            if resource.startswith(prefix):
                # snapshots and images have no account in their ARN (Service
                # Authorization Reference: arn:${Partition}:ec2:${Region}::snapshot/...)
                owner = '' if kind in ('snapshot', 'image') else account
                return f"arn:{partition}:ec2:{region}:{owner}:{kind}/{resource}"
    return ''


# Public exposure resource type -> ARN template (resource ids are names there:
# an API called "i-api" is no instance, so the type decides, not a prefix).
_EXPOSURE_ARNS = {
    'S3': 'arn:{p}:s3:::{id}',
    'EC2': 'arn:{p}:ec2:{r}:{a}:instance/{id}',
    'EBS Snapshot': 'arn:{p}:ec2:{r}::snapshot/{id}',
    'RDS': 'arn:{p}:rds:{r}:{a}:db:{id}',
    'RDS Snapshot': 'arn:{p}:rds:{r}:{a}:snapshot:{id}',
    'RDS Cluster Snapshot': 'arn:{p}:rds:{r}:{a}:cluster-snapshot:{id}',
    'Redshift': 'arn:{p}:redshift:{r}:{a}:cluster:{id}',
    'Lambda URL': 'arn:{p}:lambda:{r}:{a}:function:{id}',
    'EKS': 'arn:{p}:eks:{r}:{a}:cluster/{id}',
    'OpenSearch': 'arn:{p}:es:{r}:{a}:domain/{id}',
    'SQS Queue': 'arn:{p}:sqs:{r}:{a}:{id}',
}
# Global services (region "global" in the finding).
_GLOBAL_EXPOSURE_ARNS = {
    'CloudFront': 'arn:aws:cloudfront::{a}:distribution/{id}',
    'ECR Public': 'arn:aws:ecr-public::{a}:repository/{id}',
}


def exposure_arn(resource_type: str, resource_id: str, region: str, account: str, details=None) -> str:
    """ARN of a public exposure finding: the one the check read, else built from its type."""
    details = details if isinstance(details, dict) else {}
    known = details.get('ARN') or details.get('TopicArn')
    if known:
        return str(known)
    if resource_type == 'API Gateway' and details.get('ApiId') and region not in ('', 'global'):
        return f"arn:{partition_of(region)}:apigateway:{region}::/restapis/{details['ApiId']}"
    if resource_type in _GLOBAL_EXPOSURE_ARNS and resource_id and account:
        return _GLOBAL_EXPOSURE_ARNS[resource_type].format(a=account, id=resource_id)
    template = _EXPOSURE_ARNS.get(resource_type)
    if not template or not resource_id or not account or region in ('', 'global'):
        return ''
    return template.format(p=partition_of(region), r=region, a=account, id=resource_id)
