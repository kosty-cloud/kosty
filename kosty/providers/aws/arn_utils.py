"""ARNs for findings whose check did not set one (exclude.arns must match them)."""

# EC2 resource id prefix -> ARN resource type
_EC2_TYPES = (('i-', 'instance'), ('vol-', 'volume'), ('snap-', 'snapshot'), ('sg-', 'security-group'),
              ('ami-', 'image'), ('eipalloc-', 'elastic-ip'), ('nat-', 'natgateway'), ('vpc-', 'vpc'),
              ('subnet-', 'subnet'), ('eni-', 'network-interface'), ('lt-', 'launch-template'))


def partition_of(region: str) -> str:
    region = str(region or '')
    if region.startswith('cn-'):
        return 'aws-cn'
    if region.startswith('us-gov-'):
        return 'aws-us-gov'
    return 'aws'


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
        return f"arn:{partition}:s3:::{resource}"
    if service in ('ec2', 'ebs', 'eip', 'nat', 'snapshots', 'sg') and account and region not in ('', 'global'):
        for prefix, kind in _EC2_TYPES:
            if resource.startswith(prefix):
                return f"arn:{partition}:ec2:{region}:{account}:{kind}/{resource}"
    return ''
