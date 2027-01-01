#!/usr/bin/env python3
"""Regenerate kosty/core/_compliance_data.py, the compliance control mapping.

Axis B of kosty 3.14 maps checks to the controls of two frameworks:

  CIS  — CIS AWS Foundations Benchmark v3.0.0. Each recommendation number used
         here is backed by the AWS Security Hub v3.0.0 crosswalk (the standard
         arn:...:standards/cis-aws-foundations-benchmark/v/3.0.0): only numbers
         AWS publishes a Security Hub control for are asserted, so the mapping
         never invents a CIS number.
  FSBP — AWS Foundational Security Best Practices. Every control id used here
         exists in the published FSBP standard.

The authored source lives in this script (CONTROLS and RAW_MAP below). The
mapping is *curated*, not exhaustive: a check is mapped only where it clearly
tests a specific control. Coverage is therefore reported against the controls
kosty maps, never the whole benchmark (an honest denominator).

    python scripts/generate_compliance_map.py            # rewrite the module
    python scripts/generate_compliance_map.py --check    # exit 1 if it differs

Exit 2, nothing written, when the source is inconsistent (a mapped control is
not in the catalogue, an id is malformed, an empty list ...). The committed
module is pinned by a digest test (tests/test_regress_lot200_compliance.py);
after editing the source here, run the script and the test updates follow.
"""

import argparse
import hashlib
import os
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
MODULE_PATH = os.path.join(ROOT, 'kosty', 'core', '_compliance_data.py')

CIS_VERSION = '3.0.0'
FSBP_VERSION = '1.0.0'

# --------------------------------------------------------------------------
# Catalogue: control id -> published title.
#
# CIS is the FULL AWS Security Hub v3.0.0 crosswalk catalogue (every CIS v3.0.0
# recommendation that Security Hub supports as an automated control), so the
# compliance matrix can tell covered controls from ones kosty does not map yet
# (not-covered). Recommendation numbers that Security Hub only checks manually
# (e.g. all of Section 4 monitoring) are deliberately absent: they are not in
# the crosswalk, so mapping them would break the "backed by the crosswalk" rule.
# A CIS entry NOT referenced by RAW_MAP below is a genuine not-covered gap.
#
# FSBP stays the mapped-only set (every FSBP control here is referenced by
# RAW_MAP), so the FSBP matrix has no not-covered axis — only compliant /
# non-compliant, as agreed for 3.15.
#
# CIS titles are the AWS Security Hub v3.0.0 control titles for the
# recommendation; FSBP titles are the FSBP standard titles, verbatim.
# --------------------------------------------------------------------------
CONTROLS = {
    'CIS': {
        '1.2': 'Security contact information should be provided for an AWS account',
        '1.4': 'IAM root user access key should not exist',
        '1.5': 'MFA should be enabled for the root user',
        '1.6': 'Hardware MFA should be enabled for the root user',
        '1.8': 'IAM password policy requires minimum password length of 14 or greater',
        '1.9': 'IAM password policy prevents password reuse',
        '1.10': 'MFA should be enabled for all IAM users that have a console password',
        '1.12': 'IAM user credentials unused for 45 days should be removed',
        '1.14': "IAM users' access keys should be rotated every 90 days or less",
        '1.15': 'IAM users should not have IAM policies attached',
        '1.17': 'Ensure a support role has been created to manage incidents with AWS Support',
        '1.19': 'Expired SSL/TLS certificates managed in IAM should be removed',
        '1.20': 'IAM Access Analyzer external access analyzer should be enabled',
        '1.22': 'IAM identities should not have the AWSCloudShellFullAccess policy attached',
        '2.1.1': 'S3 general purpose buckets should require requests to use TLS',
        '2.1.2': 'S3 general purpose buckets should have MFA delete enabled',
        '2.1.4': 'S3 general purpose buckets should have block public access settings enabled',
        '2.2.1': 'EBS default encryption should be enabled',
        '2.3.1': 'RDS DB instances should have encryption at-rest enabled',
        '2.3.2': 'RDS automatic minor version upgrades should be enabled',
        '2.3.3': 'RDS DB Instances should prohibit public access, as determined by the '
                 'PubliclyAccessible configuration',
        '2.4.1': 'Elastic File System should be configured to encrypt file data at-rest using AWS KMS',
        '3.1': 'CloudTrail should be enabled and configured with at least one multi-Region '
               'trail that includes read and write management events',
        '3.2': 'CloudTrail log file validation should be enabled',
        '3.3': 'AWS Config should be enabled and use the service-linked role for resource recording',
        '3.4': 'Ensure S3 bucket access logging is enabled on the CloudTrail S3 bucket',
        '3.5': 'CloudTrail should have encryption at-rest enabled',
        '3.6': 'AWS KMS key rotation should be enabled',
        '3.7': 'VPC flow logging should be enabled in all VPCs',
        '5.1': 'Network ACLs should not allow ingress from 0.0.0.0/0 to port 22 or port 3389',
        '5.2': 'EC2 security groups should not allow ingress from 0.0.0.0/0 to remote server '
               'administration ports',
        '5.3': 'EC2 security groups should not allow ingress from ::/0 to remote server '
               'administration ports',
        '5.4': 'VPC default security groups should not allow inbound or outbound traffic',
        '5.6': 'EC2 instances should use Instance Metadata Service Version 2 (IMDSv2)',
    },
    'FSBP': {
        'ACM.1': 'Imported and ACM-issued certificates should be renewed after a specified time period',
        'APIGateway.1': 'API Gateway REST and WebSocket API execution logging should be enabled',
        'APIGateway.4': 'API Gateway should be associated with a WAF Web ACL',
        'APIGateway.8': 'API Gateway routes should specify an authorization type',
        'APIGateway.11': 'API Gateway domain names should use recommended security policies',
        'CloudFront.3': 'CloudFront distributions should require encryption in transit',
        'CloudFront.5': 'CloudFront distributions should have logging enabled',
        'CloudFront.6': 'CloudFront distributions should have WAF enabled',
        'CloudFront.13': 'CloudFront distributions should use origin access control',
        'CloudTrail.1': 'CloudTrail should be enabled and configured with at least one multi-Region '
                        'trail that includes read and write management events',
        'CloudTrail.2': 'CloudTrail should have encryption at-rest enabled',
        'CloudTrail.4': 'CloudTrail log file validation should be enabled',
        'Config.1': 'AWS Config should be enabled and use the service-linked role for resource recording',
        'DynamoDB.6': 'DynamoDB tables should have deletion protection enabled',
        'ECS.4': 'ECS containers should run as non-privileged',
        'ECS.5': 'ECS containers should be limited to read-only access to root filesystems',
        'EFS.1': 'Elastic File System should be configured to encrypt file data at-rest using AWS KMS',
        'EKS.8': 'EKS clusters should have audit logging enabled',
        'ECR.1': 'ECR private repositories should have image scanning configured',
        'ECR.2': 'ECR private repositories should have tag immutability configured',
        'EC2.1': 'Amazon EBS snapshots should not be configured to be publicly restorable',
        'EC2.2': 'VPC default security groups should not allow inbound or outbound traffic',
        'EC2.3': 'Attached Amazon EBS volumes should be encrypted at-rest',
        'EC2.6': 'VPC flow logging should be enabled in all VPCs',
        'EC2.7': 'EBS default encryption should be enabled',
        'EC2.8': 'EC2 instances should use Instance Metadata Service Version 2 (IMDSv2)',
        'EC2.9': 'Amazon EC2 instances should not have a public IPv4 address',
        'EC2.19': 'Security groups should not allow unrestricted access to ports with high risk',
        'ELB.1': 'Application Load Balancer should be configured to redirect all HTTP requests to HTTPS',
        'ELB.5': 'Application and Classic Load Balancers logging should be enabled',
        'ELB.17': 'Application and Network Load Balancers with listeners should use recommended '
                  'security policies',
        'ElastiCache.4': 'ElastiCache replication groups should be encrypted at rest',
        'ElastiCache.5': 'ElastiCache replication groups should be encrypted in transit',
        'GuardDuty.1': 'GuardDuty should be enabled',
        'KMS.5': 'KMS keys should not be publicly accessible',
        'IAM.1': 'IAM policies should not allow full "*" administrative privileges',
        'IAM.2': 'IAM users should not have IAM policies attached',
        'IAM.3': "IAM users' access keys should be rotated every 90 days or less",
        'IAM.5': 'MFA should be enabled for all IAM users that have a console password',
        'IAM.7': 'Password policies for IAM users should have strong configurations',
        'IAM.8': 'Unused IAM user credentials should be removed',
        'IAM.28': 'IAM Access Analyzer external access analyzer should be enabled',
        'Lambda.1': 'Lambda function policies should prohibit public access',
        'Opensearch.1': 'OpenSearch domains should have encryption at rest enabled',
        'Lambda.2': 'Lambda functions should use supported runtimes',
        'RDS.2': 'RDS DB Instances should prohibit public access, as determined by the '
                 'PubliclyAccessible configuration',
        'Redshift.10': 'Redshift clusters should be encrypted at rest',
        'RDS.3': 'RDS DB instances should have encryption at-rest enabled',
        'RDS.11': 'RDS DB instances should have automatic backups enabled',
        'RDS.13': 'RDS automatic minor version upgrades should be enabled',
        'RDS.25': 'RDS database instances should use a custom administrator username',
        'S3.1': 'S3 general purpose buckets should have block public access settings enabled',
        'S3.2': 'S3 general purpose buckets should block public read access',
        'S3.3': 'S3 general purpose buckets should block public write access',
        'S3.8': 'S3 general purpose buckets should block public access',
        'S3.9': 'S3 general purpose buckets should have server access logging enabled',
        'SQS.1': 'Amazon SQS queues should be encrypted at rest',
        'SSM.2': 'Amazon EC2 instances managed by Systems Manager should have a patch compliance '
                 'status of COMPLIANT after a patch installation',
        'SageMaker.1': 'Amazon SageMaker notebook instances should not have direct internet access',
        'SageMaker.3': 'Users should not have root access to SageMaker notebook instances',
        'SecretsManager.1': 'Secrets Manager secrets should have automatic rotation enabled',
        'SecurityHub.1': 'Security Hub should be enabled',
    },
}

# --------------------------------------------------------------------------
# The mapping: check_id -> {framework: [control ids]}. Curated; each entry is a
# clear, defensible correspondence. A check absent here maps to no control.
# --------------------------------------------------------------------------
RAW_MAP = {
    # IAM
    'aws-iam-002': {'CIS': ['1.4']},                              # root access keys
    'aws-iam-003': {'CIS': ['1.5']},                              # root MFA
    'aws-iam-004': {'CIS': ['1.10'], 'FSBP': ['IAM.5']},          # console users without MFA
    'aws-iam-008': {'CIS': ['1.10'], 'FSBP': ['IAM.5']},          # admin users without MFA
    'aws-iam-005': {'CIS': ['1.14'], 'FSBP': ['IAM.3']},          # keys older than 90 days
    'aws-iam-006': {'CIS': ['1.12'], 'FSBP': ['IAM.8']},          # keys unused 90+ days
    'aws-iam-009': {'FSBP': ['IAM.1']},                           # Action:* / Resource:*
    'aws-iam-010': {'CIS': ['1.8', '1.9'], 'FSBP': ['IAM.7']},    # weak password policy
    'aws-iam-011': {'FSBP': ['IAM.7']},                           # missing rotation policy
    'aws-iam-013': {'CIS': ['1.15'], 'FSBP': ['IAM.2']},          # inline policies
    # S3
    'aws-s3-004': {'CIS': ['2.1.4'], 'FSBP': ['S3.2']},           # public read via ACL
    'aws-s3-005': {'CIS': ['2.1.4'], 'FSBP': ['S3.3']},           # public write
    'aws-s3-008': {'FSBP': ['S3.9']},                             # no access logging
    'aws-s3-009': {'FSBP': ['S3.8']},                             # wildcard principal
    'aws-s3-010': {'CIS': ['2.1.2']},                             # no MFA delete
    'aws-s3-013': {'CIS': ['2.1.4'], 'FSBP': ['S3.1']},           # account block public access
    # EBS / EC2
    'aws-ebs-004': {'FSBP': ['EC2.3']},                           # unencrypted in-use volumes
    'aws-ebs-005': {'FSBP': ['EC2.1']},                           # public EBS snapshots
    'aws-ec2-005': {'CIS': ['5.2'], 'FSBP': ['EC2.19']},          # SSH 0.0.0.0/0
    'aws-ec2-006': {'CIS': ['5.2'], 'FSBP': ['EC2.19']},          # RDP 0.0.0.0/0
    'aws-ec2-007': {'FSBP': ['EC2.19']},                          # db ports to internet
    'aws-ec2-008': {'FSBP': ['EC2.9']},                           # public IPs on non-web
    'aws-ec2-010': {'CIS': ['5.6'], 'FSBP': ['EC2.8']},           # IMDSv1
    'aws-ec2-011': {'FSBP': ['EC2.3']},                           # unencrypted EBS on instance
    # Security groups
    'aws-sg-001': {'CIS': ['5.2'], 'FSBP': ['EC2.19']},           # SSH/RDP 0.0.0.0/0
    'aws-sg-002': {'FSBP': ['EC2.19']},                           # all ports 0.0.0.0/0
    'aws-sg-004': {'FSBP': ['EC2.19']},                           # db ports 0.0.0.0/0
    # VPC
    'aws-vpc-001': {'CIS': ['3.7'], 'FSBP': ['EC2.6']},           # VPC flow logs
    'aws-vpc-002': {'CIS': ['5.4'], 'FSBP': ['EC2.2']},           # default SG inbound rules
    # RDS
    'aws-rds-008': {'CIS': ['2.3.3'], 'FSBP': ['RDS.2']},         # publicly accessible
    'aws-rds-009': {'CIS': ['2.3.1'], 'FSBP': ['RDS.3']},         # unencrypted storage
    'aws-rds-010': {'FSBP': ['RDS.25']},                          # default master username
    'aws-rds-012': {'FSBP': ['RDS.11']},                          # backups disabled
    'aws-rds-014': {'CIS': ['2.3.2'], 'FSBP': ['RDS.13']},        # auto minor version upgrade
    # Logging / detection
    'aws-cloudtrail-001': {'CIS': ['3.1'], 'FSBP': ['CloudTrail.1']},
    'aws-cloudtrail-002': {'CIS': ['3.2'], 'FSBP': ['CloudTrail.4']},
    'aws-cloudtrail-003': {'CIS': ['3.5'], 'FSBP': ['CloudTrail.2']},
    'aws-config-001': {'CIS': ['3.3'], 'FSBP': ['Config.1']},
    'aws-dynamodb-002': {'FSBP': ['DynamoDB.6']},                  # deletion protection
    'aws-efs-001': {'CIS': ['2.4.1'], 'FSBP': ['EFS.1']},          # EFS encryption at rest
    'aws-ebs-008': {'CIS': ['2.2.1'], 'FSBP': ['EC2.7']},          # EBS encryption by default (account)
    'aws-opensearch-001': {'FSBP': ['Opensearch.1']},             # OpenSearch encryption at rest
    'aws-redshift-001': {'FSBP': ['Redshift.10']},                # Redshift encryption at rest
    'aws-eks-001': {'FSBP': ['EKS.8']},                           # EKS control-plane audit logging
    'aws-ecs-002': {'FSBP': ['ECS.5']},                           # ECS read-only root filesystem
    'aws-ecr-001': {'FSBP': ['ECR.1']},                           # ECR scan on push
    'aws-ecr-002': {'FSBP': ['ECR.2']},                           # ECR tag immutability
    'aws-kms-001': {'CIS': ['3.6']},                              # CMK rotation (no FSBP control)
    'aws-kms-002': {'FSBP': ['KMS.5']},                           # public key policy
    'aws-guardduty-001': {'FSBP': ['GuardDuty.1']},
    'aws-securityhub-001': {'FSBP': ['SecurityHub.1']},          # Security Hub enabled
    'aws-accessanalyzer-001': {'CIS': ['1.20'], 'FSBP': ['IAM.28']},  # external-access analyzer enabled
    # CloudFront
    'aws-cloudfront-001': {'FSBP': ['CloudFront.6']},             # WAF web ACL
    'aws-cloudfront-002': {'FSBP': ['CloudFront.3']},             # require encryption in transit
    'aws-cloudfront-004': {'FSBP': ['CloudFront.5']},             # access logging
    'aws-cloudfront-005': {'FSBP': ['CloudFront.13']},            # origin access control (OAC/OAI)
    # Compute / app
    'aws-lambda-002': {'FSBP': ['Lambda.1']},                     # public Lambda
    'aws-lambda-003': {'FSBP': ['Lambda.2']},                     # outdated runtime
    'aws-ecs-001': {'FSBP': ['ECS.4']},                           # privileged containers
    'aws-sqs-001': {'FSBP': ['SQS.1']},                           # SQS no encryption
    'aws-secretsmanager-002': {'FSBP': ['SecretsManager.1']},     # no rotation
    'aws-acm-001': {'FSBP': ['ACM.1']},                           # expiring certificates
    'aws-ssm-001': {'FSBP': ['SSM.2']},                           # missing patches
    'aws-elasticache-001': {'FSBP': ['ElastiCache.4']},           # no encryption at rest
    'aws-elasticache-002': {'FSBP': ['ElastiCache.5']},           # no encryption in transit
    'aws-sagemaker-006': {'FSBP': ['SageMaker.1']},               # notebook internet access
    'aws-sagemaker-007': {'FSBP': ['SageMaker.3']},               # notebook root access
    # Load balancers
    'aws-lb-002': {'FSBP': ['ELB.1']},                            # HTTP without HTTPS
    'aws-lb-004': {'FSBP': ['ELB.17']},                           # deprecated TLS
    'aws-lb-005': {'FSBP': ['ELB.5']},                            # no access logs
    # API Gateway
    'aws-apigateway-002': {'FSBP': ['APIGateway.4']},             # not protected by WAF
    'aws-apigateway-003': {'FSBP': ['APIGateway.8']},             # no authorization
    'aws-apigateway-004': {'FSBP': ['APIGateway.1']},             # logging disabled
    'aws-apigateway-008': {'FSBP': ['APIGateway.11']},            # custom domain TLS policy
}

CHECK_ID_RE = re.compile(r'[a-z0-9]+-[a-z0-9]+-\d+')
CIS_RE = re.compile(r'\d+(\.\d+){1,2}')
FSBP_RE = re.compile(r'[A-Za-z0-9]+\.\d+')


class SourceError(ValueError):
    """The authored source is inconsistent."""


def _cis_key(control_id):
    return tuple(int(part) for part in control_id.split('.'))


def _fsbp_key(control_id):
    service, num = control_id.split('.')
    return (service, int(num))


def _sort_controls(framework, controls):
    key = _cis_key if framework == 'CIS' else _fsbp_key
    return sorted(dict.fromkeys(controls), key=key)


def normalise(controls, raw_map):
    """Validate the source and return (controls, map) in a deterministic form:
    control lists sorted and deduped, framework keys sorted. Raises SourceError."""
    for framework, catalogue in controls.items():
        pattern = CIS_RE if framework == 'CIS' else FSBP_RE
        for control_id, title in catalogue.items():
            if not pattern.fullmatch(control_id):
                raise SourceError(f'{framework}: malformed control id {control_id!r}')
            if not (title and title.strip()):
                raise SourceError(f'{framework} {control_id}: empty title')
    norm_map = {}
    for check_id, frameworks in raw_map.items():
        if not CHECK_ID_RE.fullmatch(check_id):
            raise SourceError(f'malformed check id {check_id!r}')
        if not frameworks:
            raise SourceError(f'{check_id}: maps to nothing')
        entry = {}
        for framework in sorted(frameworks):
            ctrls = frameworks[framework]
            if framework not in controls:
                raise SourceError(f'{check_id}: unknown framework {framework!r}')
            if not ctrls:
                raise SourceError(f'{check_id}: empty {framework} list')
            for ctrl in ctrls:
                if ctrl not in controls[framework]:
                    raise SourceError(f'{check_id}: {framework} {ctrl} not in catalogue')
            entry[framework] = _sort_controls(framework, ctrls)
        norm_map[check_id] = entry
    return controls, norm_map


def map_digest(norm_map):
    """SHA-256 of the normalised map; the digest test pins this exact value."""
    serialised = '\n'.join(
        f'{cid} ' + ';'.join(f'{fw}:{",".join(ctrls)}'
                             for fw, ctrls in sorted(frameworks.items()))
        for cid, frameworks in sorted(norm_map.items())
    )
    return hashlib.sha256(serialised.encode('utf-8')).hexdigest()


def _render_controls(controls):
    lines = ['CONTROLS = {']
    for framework in ('CIS', 'FSBP'):
        catalogue = controls[framework]
        key = _cis_key if framework == 'CIS' else _fsbp_key
        lines.append(f'    {framework!r}: {{')
        for control_id in sorted(catalogue, key=key):
            lines.append(f'        {control_id!r}: {catalogue[control_id]!r},')
        lines.append('    },')
    lines.append('}')
    return '\n'.join(lines)


def _render_map(norm_map):
    lines = ['COMPLIANCE_MAP = {']
    for check_id in sorted(norm_map):
        frameworks = norm_map[check_id]
        inner = ', '.join(f'{fw!r}: {tuple(frameworks[fw])!r}' for fw in sorted(frameworks))
        lines.append(f'    {check_id!r}: {{{inner}}},')
    lines.append('}')
    return '\n'.join(lines)


def render(controls, norm_map):
    """The text of _compliance_data.py."""
    body = [
        '"""Compliance control mappings — CIS AWS Foundations Benchmark and AWS FSBP.',
        '',
        'GENERATED by scripts/generate_compliance_map.py: do not edit by hand, run the',
        'script again. The mapping is curated (a check is mapped only where it clearly',
        'tests a control) and not exhaustive. CONTROLS["CIS"] is the full AWS Security',
        'Hub v3.0.0 crosswalk catalogue, so a CIS control no check maps is a genuine',
        'not-covered gap; CONTROLS["FSBP"] is the mapped-only set. The text coverage',
        'summary still reports against the controls kosty maps (compliance.all_controls).',
        '',
        f'CIS target: AWS Foundations Benchmark v{CIS_VERSION} (recommendation numbers from the',
        'AWS Security Hub v3.0.0 crosswalk). FSBP: AWS Foundational Security Best Practices.',
        '"""',
        '',
        f'CIS_VERSION = {CIS_VERSION!r}',
        f'FSBP_VERSION = {FSBP_VERSION!r}',
        '',
        '# framework -> {control id -> title}',
        _render_controls(controls),
        '',
        '# check_id -> {framework -> (control id, ...)}; a check absent here maps to nothing',
        _render_map(norm_map),
        '',
        '# SHA-256 of the normalised map (see scripts/generate_compliance_map.py:map_digest)',
        f'MAP_DIGEST = {map_digest(norm_map)!r}',
        '',
    ]
    return '\n'.join(body)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n', 1)[0])
    parser.add_argument('--check', action='store_true',
                        help='exit 1 if the module differs, write nothing')
    parser.add_argument('--output', default=MODULE_PATH, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        controls, norm_map = normalise(CONTROLS, RAW_MAP)
    except SourceError as exc:
        print(f'generate_compliance_map: {type(exc).__name__}: {exc}', file=sys.stderr)
        return 2
    text = render(controls, norm_map)
    if args.check:
        try:
            with open(args.output, encoding='utf-8') as handle:
                current = handle.read()
        except OSError:
            current = None
        if current != text:
            print(f'{os.path.relpath(args.output, ROOT)} differs from the source: '
                  f'run without --check')
            return 1
        print(f'{os.path.relpath(args.output, ROOT)}: {len(norm_map)} checks mapped, up to date')
        return 0
    with open(args.output, 'w', encoding='utf-8', newline='\n') as handle:
        handle.write(text)
    print(f'Written {len(norm_map)} mapped checks to {os.path.relpath(args.output, ROOT)}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
