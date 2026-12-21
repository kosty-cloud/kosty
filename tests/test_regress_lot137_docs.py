"""Regression tests for lot 137 (3.13.1): the "Upgrade notes (behaviour changes)" of 3.13.1
name the behaviour changes made later in the cycle (each documented only by a bullet further
down), the bullets of the last audit section are back in chronological order, and lb-002's
description covers a redirecting listener whose rule forwards in clear."""

import os
import re

import pytest

ROOT = os.path.join(os.path.dirname(__file__), '..')


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def _flat(text):
    """Whitespace collapsed: markers match whatever the line wrapping."""
    return re.sub(r'\s+', ' ', text)


def _section_3131():
    text = _read('docs', 'RELEASE_NOTES.md')
    return text.split('\n## Version 3.13.1 ', 1)[1].split('\n## Version ', 1)[0]


def _notes_and_bullets():
    """(upgrade notes, every 3.13.1 section after them) of the 3.13.1 release notes."""
    after = _section_3131().split('\n### Upgrade notes', 1)[1]
    notes, rest = after.split('\n### ', 1)
    return notes, rest


def _notes_groups(notes):
    """Top-level "- **Title:**" bullets of the upgrade notes, with their sub-bullets,
    by title (a title used twice, such as "Reports", has both bodies)."""
    groups = {}
    for chunk in re.split(r'\n(?=- \*\*)', notes):
        m = re.match(r'- \*\*(.+?):\*\*', chunk)
        if m:
            groups[m.group(1)] = groups.get(m.group(1), '') + '\n' + chunk
    return groups


# A behaviour change a CI script or a reader of the findings notices, made after the
# upgrade notes were written: (change, words of its bullet further down, upgrade-notes
# group that must name it, words that must appear in that group). Add a row with each
# new behaviour-change bullet of the 3.13.1 section.
CHANGES = [
    # lots 134-136 (audit 33)
    ('s3-009 public access points behind a delegating bucket', 's3-009 and access points', 'Security',
     'delegates to an Internet-origin access point'),
    ('ec2-002 needs low network too', 'ec2-002:** an instance was idle from its CPU alone', 'Costs',
     'ec2-002 also needs network I/O of 5 MB a day'),
    ('lb-003 NLB flows on half of the days', 'an NLB in front of a database pool', 'Costs',
     'on at least half of the days'),
    # exit codes
    ('exit 5 when AWS answered no call of a scan (was 0)',
     'Exit code 5 when AWS answered nothing', 'Exit codes', 'when AWS answered no call of the scan'),
    ('empty --profile / --config-file / --cross-account-role exit 2 (defaults were used)',
     '`--cross-account-role ""`', 'Exit codes',
     '`--cross-account-role` (an unset shell variable): it audited the default profile'),
    ('a check file pinned in plugins.sha256 but deleted exits 1',
     'listed in `plugins.sha256` but deleted', 'Exit codes', '`plugins.sha256` but deleted'),
    # config
    ('empty role_arn / aws_profile / ... in kosty.yaml is a configuration error',
     '`role_arn: ""`', 'Config', '`role_arn: ""`'),
    ('regions as a comma-separated string in kosty.yaml',
     'regions: "us-east-1,eu-west-1"', 'Config', '`regions: "us-east-1,eu-west-1"`'),
    ('NaN / infinite thresholds and timeouts refused',
     'NaN / infinite thresholds', 'Config', 'NaN / infinite thresholds'),
    # reports
    ('--profiles totals count a resource once',
     'is counted once in the summary', 'Reports', 'counts once in `total_issues`'),
    # costs
    ('lb-003 also needs low bytes and connections (fewer ALBs)',
     'an ALB also needs low `ProcessedBytes`', 'Costs', 'lb-003'),
    ('rds-001 / rds-002 skip Aurora DR clusters',
     "Aurora global database's secondary cluster", 'Costs', "Aurora global database's secondary cluster"),
    ('rds-001 / rds-002 report a Multi-AZ DB cluster once',
     'report a Multi-AZ DB cluster (not Aurora) once', 'Costs', 'Multi-AZ DB cluster (not Aurora) is one finding'),
    ('RDS storage-optimized families priced',
     'storage-optimized families', 'Costs', 'storage-optimized families'),
    ('rds-002 db.c6gd starts at medium', '`db.c6gd` (Multi-AZ DB clusters) starts at medium', 'Costs', '`db.c6gd`'),
    ('ec2-001 leaves a shared Multi-Attach volume out of the saving',
     'Multi-Attach volume', 'Costs', 'Multi-Attach volume'),
    ('ec2-003 / ec2-013 / rds-002 keep burstable instances above the smaller baseline',
     'ec2-003 / rds-002 / ec2-013 on burstable instances', 'Costs',
     "whose CPU would run above the smaller size's baseline"),
    # security findings
    ('lb-002 reports a redirecting listener whose rule forwards in clear',
     'redirects to HTTPS but whose rule forwards', 'Security', 'lb-002 also reports an HTTP listener that redirects'),
    ('lb-002 / lb-004 / lb-005 read Classic Load Balancers',
     'since lot 121 Classic Load Balancers too', 'Security', 'lb-002 / lb-004 / lb-005 also read Classic Load Balancers'),
    ('public-exposure lists Classic Load Balancers',
     'internet-facing Classic Load Balancers are listed', 'Security', 'public exposure lists internet-facing Classic Load Balancers'),
    ('public-exposure keeps unreadable resources, "Auth unknown"',
     '"Auth unknown"', 'Security', '"Auth unknown" when the methods cannot be listed'),
    ('iam-018 --deep keeps implicitly denied paths',
     'denies only implicitly is kept', 'Security', 'denies only implicitly'),
    ('iam-018 --deep keeps paths denied for want of a request value',
     'for want of a request value', 'Security', 'for want of a request value'),
    ('NotResource arn:aws:iam::*:* plus iam:* is an administrator',
     'plus `iam:*` is an administrator again', 'Security', 'plus `iam:*` and no MFA'),
    ('a Deny with NotResource on roles is honoured',
     'a Deny with `NotResource` on roles', 'Security',
     'a Deny with `NotResource` on roles, or on `*role*`, is honoured'),
    ('IAM wildcards and service patterns read as IAM does',
     'IAM service patterns', 'Security', '`arn:aws:s3*`'),
    ('Denies are case-sensitive on resources, `?` needs one character',
     'Denies are case-sensitive on resources', 'Security', 'Denies are case-sensitive on resources'),
    ('bedrock-004 counts InvokeAgent / InvokeInlineAgent / RetrieveAndGenerate',
     '`bedrock:InvokeAgent`', 'Security', '`bedrock:InvokeAgent`, `InvokeInlineAgent` and `RetrieveAndGenerate`'),
    ('lambda-002 reads published versions (10 most recent)',
     '10 most recent published versions', 'Security', 'lambda-002 also reads the published versions'),
    ('lambda-002 reports S3 invoke without aws:SourceAccount',
     'without `aws:SourceAccount`', 'Security', 'without `aws:SourceAccount`'),
    ('acm-001 reports expired certificates still in use',
     'an expired certificate still in use', 'Security', 'acm-001 reports an expired certificate still in use'),
    ('rds-013 knows SQL Server and RDS Custom engines',
     'rds-013 knows SQL Server', 'Security', 'rds-013 knows SQL Server'),
    ('bedrock-010 reports a bucket pinned to another account, ANDs condition keys',
     'pinned by a condition to another account', 'Security', 'bedrock-010 reports a training bucket'),
    ('s3-010 no longer reports every bucket',
     "reads boto3's `MFADelete` key", 'Security', 's3-010 no longer reports every bucket'),
    # lot 138 (audit 34)
    ('iam-012 reports web identity trust open to any token',
     'iam-012 reads web identity trust', 'Security',
     'iam-012 reports a role trusting a web identity (OIDC) provider'),
    ('public exposure EKS CIDRs covering the internet together are open',
     '`0.0.0.0/1` + `128.0.0.0/1`, `::/1` + `8000::/1`', 'Security',
     'EKS `publicAccessCidrs` covering the internet together open'),
    ('a public IP on a secondary interface / private IP, with its groups',
     'an Elastic IP on eth1 or on a secondary private IP', 'Security',
     'a public IP on a secondary interface or private IP'),
    # lot 140 (audit 34)
    ("exit 5 for a proxy's HTTP 200 HTML page (was 0)",
     "A proxy's HTTP 200 page", 'Exit codes', 'every AWS call answered with an HTML page and HTTP 200'),
    ('--save-to S3://bkt/ / s3:/bkt/ exits 2 (was written locally)',
     'Mistyped S3 URL in `save_to`', 'Exit codes', 'a mistyped S3 URL in `--save-to`'),
    ('save_to: "S3://bkt/" in kosty.yaml is a configuration error',
     'Mistyped S3 URL in `save_to`', 'Config', '`save_to: "S3://bkt/"`'),
    ('--save-to s3:// behind a proxy page exits 1 (was "saved", 0)',
     'the S3 client saving the report', 'Exit codes', 'when a proxy answers the S3 upload with an HTML page'),
    # lot 142 (audit 35)
    ('a report upload a proxy blocks is "not saved" (was a traceback)',
     "page's `ResponseParserError` was not among", 'Exit codes', 'a report upload the proxy blocks after the'),
    ('--save-to " s3://bkt/" exits 2 (was written locally)',
     'S3 URL with spaces around it', 'Exit codes', '`" s3://bkt/"` with spaces'),
    ('save_to: " s3://bkt/" is a configuration error',
     'S3 URL with spaces around it', 'Config', 'So is an S3 URL with spaces around it'),
    # lot 143 (audit 35)
    ('exclude.arns of a Multi-AZ DB cluster member drops the cluster',
     '`exclude.arns` on the DB instances of a Multi-AZ DB cluster', 'Costs',
     'an `exclude.arns` pattern matching one of its DB instances'),
    ('route53-001 prices zones beyond 25 at $0.10, "at least"',
     'route53-001 hosted zone price tiers', 'Costs', 'route53-001 prices an empty hosted zone $0.10/mo'),
    ('rds-006 skips a cluster whose DB instances all match exclude.arns',
     'rds-006, which has long reported an Aurora or Multi-AZ DB cluster', 'Costs',
     'rds-006 no longer reports a cluster whose DB instances all match `exclude.arns`'),
    ('sagemaker-008 skips multi-model endpoints',
     'sagemaker-008 multi-model endpoints', 'Costs', 'sagemaker-008 skips multi-model endpoints'),
    ('bedrock-011 / bedrock-012 warn when the Logs Insights query does not complete',
     'bedrock-011 / bedrock-012 queries that do not complete', 'Messages',
     'warn when their CloudWatch Logs Insights query does not complete'),
    ('organization TOP COST SAVINGS lines name the account',
     'Organization "TOP COST SAVINGS"', 'Reports', 'each "TOP COST SAVINGS" line of the console summary names its account'),
    # lot 144 (audit 35)
    ('public exposure / bedrock-010 public access points behind a delegating bucket',
     'Public exposure and bedrock-010 read access points', 'Security',
     'public exposure and bedrock-010 report a bucket that delegates'),
    ('the internet through several rules or groups is open',
     'The internet through several rules or groups', 'Security',
     'The internet opened by several rules or groups together'),
    ('iam-012 honours a "Deny unless" on the subject',
     'iam-012 reads a "Deny unless" on the subject', 'Security', 'pinned by a "Deny unless" on the subject'),
    # lot 145 (audit 35): changes of earlier lots the upgrade notes did not name
    ('save_to: ~/reports is the home directory (refused outside the cwd, exit 1)',
     '`save_to: ~/reports` expands', 'Config', '`save_to: "~/reports"` is the `reports` directory of your home'),
    ('the RDS checks skip Neptune and DocumentDB instances where their setting does not apply (lot 162)',
     'Neptune and DocumentDB instances (returned by the RDS API) are skipped', 'Findings that change',
     'DocumentDB instances the RDS API returns where the setting they read does not apply to them'),
    ('eip-001 skips service-managed addresses',
     'eip-001 skips service-managed addresses', 'Findings that change', 'eip-001 skips service-managed addresses'),
    ('bedrock-003 new MEDIUM finding: guardrail enforced for some models only',
     'bedrock-003 reports a guardrail enforced for some models only', 'Security',
     'bedrock-003 reports a guardrail enforced for some models only as MEDIUM'),
    ('iam-012 reports Principal * pinned to another account without ExternalId',
     'iam-012 flags `Principal "*"` pinned to another account', 'Security',
     'iam-012 reports a role trusting `Principal "*"` pinned to another account'),
    ('rds-004 skips the DB instances of a Multi-AZ DB cluster',
     'rds-004 on a Multi-AZ DB cluster', 'Findings that change',
     'rds-004 skips a DB instance of a Multi-AZ DB cluster'),
    ('rds-006 reports an Aurora cluster once under its cluster ARN',
     'rds-006 reports an Aurora cluster once', 'Findings that change',
     'rds-006 reports an Aurora cluster once, under its cluster ARN'),
    ('rds-003 skips Oracle mounted replicas', 'Oracle mounted replicas are not idle', 'Findings that change',
     'rds-003 skips Oracle mounted replicas'),
    ('snapshots-001 prices archived snapshots as full snapshots', 'archived snapshots priced as full snapshots',
     'Findings that change', 'snapshots-001 prices an archived snapshot as a full snapshot'),
    ('bedrock-011 premium Claude families whatever the version', 'premium Claude\n  families whatever the version',
     'Findings that change', 'bedrock-011 knows the premium Claude families whatever the version'),
    ('lot 84 Bedrock / SageMaker / CloudWatch scope changes', 'bedrock-005 skips regions without Bedrock',
     'Findings that change', 'bedrock-007 counts only the models that support prompt caching'),
    ('global resources reported once per check, resource and issue', 'bedrock-010 reports a bucket once with its ARN',
     'Findings that change', 'keeps\n    one finding per check, resource and issue'),
    ('cloudwatch-003 skips every /aws/ namespace', 'nor any other `/aws/...` namespace', 'Costs',
     'cloudwatch-003 skips every `/aws/...` namespace'),
    ('nat-002 skips regional NAT gateways', 'regional\n  gateways are never "in the same AZ"', 'Severity and scope',
     'nat-002\n    skips regional NAT gateways'),
    ('sagemaker-001 / -008 read InstancePools variants', 'SageMaker variants with `InstancePools` have their',
     'Severity and scope', 'read the\n    instance types of variants with `InstancePools`'),
    # lot 146 (audit 36)
    ('iam-012 honours a "Deny unless" for AWS principals',
     'iam-012 reads a "Deny unless" for AWS principals', 'Security',
     'pins the organization or requires a literal ExternalId'),
    ('ec2-008 counts only web ports open to a public source',
     'ec2-008 counts only web ports open to a public source', 'Security',
     'ec2-008 reports an instance whose web ports are open to no public IPv4 source'),
    ('iam-012 policy-variable ExternalId',
     'a policy\n  variable (`sts:ExternalId` = `${aws:PrincipalAccount}`', 'Security',
     'iam-012 reports (HIGH) a role whose ExternalId is a policy variable'),
    # lot 148 (audit 36)
    ('minimum boto3 / botocore 1.43.1', 'Minimum boto3 / botocore 1.43.1', 'Dependencies',
     'boto3 / botocore 1.43.1 at least (was 1.41.2)'),
    ('--save-to with invisible characters around s3: exits 2', 'Invisible characters around an S3 URL',
     'Exit codes', 'with spaces or\n    invisible characters around it'),
    ('per-service / ai: save_to config errors exit 1 before the credentials',
     'check the report settings first', 'Config',
     'are checked before the credentials in\n  every command (a profile\'s save_to where it is used), while the save location check'),
    # lot 147 (audit 36)
    ('TOP COST SAVINGS lines count their cost findings', '"TOP COST SAVINGS" counted security findings',
     'Reports', 'Each "TOP COST SAVINGS" line counts its cost findings'),
    ('cloudwatch-003 prices metrics from the price tiers', 'cloudwatch-003 custom metric price tiers', 'Costs',
     'cloudwatch-003 prices an unused custom metric from the region\'s custom metric count'),
    # lot 150 (audit 37)
    ('iam-012: aws:userid of a root or federated user lets nobody in',
     'lets nobody in:\n  AssumeRole is called with "IAM user or IAM role" credentials', 'Security',
     '`<account>:<name>` / `<account>:*` (federated users)'),
    ('cloudwatch-003 Free Tier shared by the regions and accounts of an organization',
     'once to all the regions of an account and, in an AWS Organization', 'Costs',
     'the Free Tier\'s 10 metrics are not taken off\n    a region\'s metrics'),
    # lot 149
    ('iam-012 HIGH for another account\'s unique role / user id',
     'iam-012 tells another account\'s unique ids', 'Security',
     'HIGH (was CRITICAL) when it names another account\'s unique\n    role or user id'),
    # lot 151 (audit 37)
    ('s3: save_to ending in a selector / tags after a letter exits 2 (1 in kosty.yaml)',
     'Variation selectors and tags at the end of an S3 URL', 'Exit codes',
     '`s3://bkt/reports` followed by U+FE0F (uploaded under an invisible key)'),
    ('a save_to of invisible characters only is empty (exit 2 / 1)',
     'A save_to of invisible characters only is empty', 'Exit codes',
     'a `--save-to` of invisible characters only'),
    ('--profiles no longer validates a profile block\'s output',
     '`--profiles` and a profile\'s `output:`', 'Config',
     'no longer validates a profile block\'s `output:`'),
    ('a path segment with invisible characters around it exits 2 (1 in kosty.yaml)',
     'Invisible characters around a path segment', 'Exit codes',
     'a `--save-to` with a path segment,\n    local or S3, made of invisible characters or with one around it'),
    ('other standardized variation sequences refused at the end of a segment',
     'are refused too at the end of an S3 URL', 'Exit codes',
     'also the other\n    standardized variation sequences ending a segment'),
    ('--profiles no longer validates a profile block\'s save_to (any type)',
     '`save_to: 123`, a list, `true`) failed the profile', 'Config',
     '`output: xml` or `save_to: 123` in a profile failed that profile'),
    # lot 152 (audit 38)
    ('iam-012 ignores a trust statement allowing only sts:TagSession',
     'iam-012 reads the Action of a trust statement', 'Security',
     'iam-012 no longer reports a trust statement that allows only `sts:TagSession`'),
    ('iam-012 root / federated aws:userid in every operator form',
     'iam-012: every form of a root / federated-user `aws:userid`', 'Security',
     '`StringEquals`, `StringLike`, `StringEqualsIgnoreCase` or `ForAnyValue:`'),
    ('iam-012 own-account unique id: no finding (was CRITICAL in 3.13.0)',
     'aws:userid` restricts the caller', 'Security',
     'no finding when it names a unique id of the account\'s own role or\n    user'),
    # lot 153 (audit 38)
    ('cloudwatch-003 lists only the metrics published in the past 3 hours',
     'cloudwatch-003 and metrics no longer published', 'Costs',
     'cloudwatch-003 lists only the custom metrics published in the past three hours'),
    ('JSON reports and the console name the price basis of the savings',
     'Savings name their price basis', 'Reports', 'Every JSON report has a top-level `pricing_basis`'),
    # lot 154 (audit 38)
    ('save_to: ~ (YAML null) is a config error (exit 1)',
     '`save_to: ~` is not "unset":', 'Config',
     '`save_to: ~` (an unquoted `~`, `null` or nothing after the colon: YAML null) is a\n'
     '    configuration error, exit 1'),
    ('a profile\'s save_to replaced by --save-to is not validated, whatever its type',
     'A profile\'s save_to replaced by `--save-to`', 'Config',
     '`save_to: 123`\n    with `kosty audit --profile b --save-to ok/` runs (it exited 1)'),
    ('--profiles no longer validates a profile\'s save_to_allow_outside',
     '`--profiles` and a profile\'s `save_to_allow_outside:`', 'Config',
     'no longer validates a profile\'s `save_to_allow_outside:`'),
    ('kosty.yaml timeouts on the S3, startup STS and AssumeRole STS clients',
     'kosty.yaml timeouts on every client', 'Config',
     '`--save-to s3://` upload, the startup STS calls and the AssumeRole STS client'),
    ('s3:// without a bucket exits 2 (1 in kosty.yaml)',
     '`s3://` without a bucket', 'Exit codes',
     '2: `--save-to s3://` or `s3:///x/` (no bucket name)'),
    ('U+1D159 refused in a save_to segment (drawn characters stay accepted)',
     'Drawn characters in a save_to path segment', 'Exit codes',
     'U+1D159 MUSICAL SYMBOL NULL NOTEHEAD (drawn blank)'),
    ('a hung network mount times out (exit 1) instead of hanging',
     'A hung network mount inside the timeout', 'Exit codes',
     '1: a network `--save-to` path on a hung mount times out after 10 s'),
    # lot 154 review
    ('untuned S3 / STS clients follow kosty\'s client defaults (standard, 4 attempts, 60 s)',
     'they get kosty\'s client defaults', 'Config',
     'now follow kosty\'s client defaults, as the check clients do'),
    ('a profile\'s save_to: null no longer unsets the default block\'s',
     'whatever its type (a number, a list, null', 'Config',
     '`save_to: null` in a profile no longer unsets the\n    `save_to` of `default:`'),
    # lot 155
    ('an S3 save_to bucket name with an impossible character exits 2 (1 in kosty.yaml)',
     'S3 bucket names in save_to', 'Exit codes',
     'an S3 `save_to` whose bucket name has a character no bucket name can\n    have'),
    # lot 156 (audit 39)
    ('iam-012: a Deny of sts:AssumeRole no longer hides a "*" web identity / SAML Allow',
     'iam-012 judges each assume action with its own Denies', 'Security',
     'iam-012 judges each assume action an Allow to `Principal "*"` covers'),
    # lot 157 (audit 39)
    ('rds-003 skips a replica that has replicas of its own',
     'rds-003 and replicas that feed other replicas', 'Severity and scope',
     'rds-003 skips a replica that has replicas of its own'),
    ('lambda-001 skips us-east-1 functions CloudFront runs as Lambda@Edge',
     'lambda-001 and Lambda@Edge', 'Severity and scope',
     'lambda-001 skips a us-east-1 function a CloudFront distribution of the account runs as\n    Lambda@Edge'),
    ('rds-007 skips instances where Performance Insights cannot be enabled',
     'rds-007 where Performance Insights cannot be enabled', 'Severity and scope',
     'rds-007 skips instances where Performance Insights cannot be enabled'),
    ('apigateway-001 names a REST API by its id and carries its ARN',
     'apigateway-001 and REST APIs sharing a name', 'Reports',
     'apigateway-001 names an unused REST API by its id'),
    # lot 157 review
    ('rds-001 skips relay replicas; an idle primary names its read replicas',
     'rds-001 and relay replicas:**', 'Severity and scope',
     'rds-001 also skips a replica that has replicas of its own'),
    ('apigateway-001 reads the ASCII ApiName (or the id)',
     'apigateway-001 and non-ASCII API names', 'Severity and scope',
     'apigateway-001 reads each REST API\'s traffic under its CloudWatch `ApiName`'),
    ('rds-007 skips RDS Custom',
     'rds-007 and RDS Custom', 'Severity and scope', 'and RDS Custom (`custom-*` engines)'),
    ('lambda-001 reports container image functions when CloudFront is unreadable',
     'lambda-001 when CloudFront cannot be read', 'Severity and scope',
     'lambda-001 reports a container image function in us-east-1'),
    # lot 159 (audit 40)
    ('iam-012 reports the worst Allow statement of a trust policy, not the first',
     'iam-012 reports the worst trust statement', 'Security',
     'iam-012 judges every Allow statement of a trust policy and reports the worst'),
    ('iam-012 reads a Deny on {"AWS": "*"} for an {"AWS": "*"} web identity / SAML Allow, and a Deny '
     'without condition',
     'iam-012 reads a Deny without condition', 'Security',
     'iam-012 reads a Deny on `{"AWS": "*"}` for a web identity / SAML Allow on `{"AWS": "*"}`'),
    # lot 159 review
    ('iam-012: a Deny on {"AWS": "*"} is judged both ways for an Allow to Principal "*"',
     'iam-012 and `Principal "*"` with a Deny on `{"AWS": "*"}`', 'Security',
     'a Deny on `{"AWS": "*"}` is judged both ways (read and not read), the\n    worst reported'),
    ('iam-012 reports the worst provider of a Federated list',
     'iam-012 judges every provider of a `Federated` list', 'Security',
     'Every provider of a `Federated` list is judged too'),
    # lot 159 review 2
    ('iam-012: Principal "*" pinned by aws:SourceIp is HIGH when a Deny on {"AWS": "*"} pins another account',
     'its pin to another\n  account without ExternalId makes a HIGH', 'Security',
     'iam-012 reports (HIGH) `Principal "*"` (or `{"AWS": "*"}`) pinned by `aws:SourceIp`'),
    # lot 161 (audit 40)
    ('audit --profiles times out (exit 1) on a hung network share instead of hanging',
     '`audit --profiles` reports on a hung network share', 'Exit codes',
     '1: `audit --profiles` writing its reports to a network share that stops answering'),
    ('a ZWJ after an Arabic letter and its combining marks stays accepted in save_to',
     'A ZWJ after an Arabic letter carrying a combining mark', 'Exit codes',
     'a ZWJ also after an Arabic letter that joins,\n    with or without combining marks between them'),
    ('the Pricing basis line goes with a dollar figure shown',
     'The "Pricing basis" line goes with a dollar figure shown', 'Messages',
     'The "Pricing basis:" line is printed under a dollar figure the console shows'),
    # lot 162 (audit 41)
    ('the RDS checks judge Neptune / DocumentDB where the setting applies (public Neptune: rds-008)',
     'The RDS checks judge Neptune and DocumentDB where the setting applies', 'Findings that change',
     # (rds-009: both since lot 166)
     'rds-007\n  judges DocumentDB, rds-008 / rds-014 Neptune, rds-006 / rds-009 / rds-011 both'),
    ('iam-012: a Deny on {"AWS": "*"} covers the AWS part of an Allow with other keys',
     'iam-012 and an Allow to `{"AWS": "*"}` with other keys', 'Security',
     'iam-012 and an Allow to `{"AWS": "*"}` with other keys (`"Service"`, `"Federated"`)'),
    ('iam-012: aws:PrincipalArn names no other account in a web identity / SAML request',
     'iam-012: no "another account" from `aws:PrincipalArn` for web identity / SAML', 'Security',
     'for `sts:AssumeRole` only (a web identity / SAML\n    request is unsigned'),
    # lot 162 review
    ('iam-012: aws:PrincipalArn / PrincipalOrgID / PrincipalOrgPaths conditions close a web identity provider',
     'iam-012: keys a web identity request does not carry close the provider', 'Security',
     'nor when a condition on\n    `aws:PrincipalArn`, `aws:PrincipalOrgID` or `aws:PrincipalOrgPaths` closes the provider'),
    ('rds-006 reads the retention of a DB cluster on the cluster',
     'rds-014 on Neptune, rds-006 on a DB cluster', 'Findings that change',
     "rds-006 reads a\n  cluster member's retention on its DB cluster"),
    # lot 163 (audit 41)
    ('rds-001 / rds-002 keep the Aurora failover reader',
     'The Aurora failover reader is no idle or oversized database', 'Costs',
     'the reader an Aurora failover would promote while the writer is in use'),
    ('rds-001 / rds-003 skip RDS Blue/Green deployments',
     '**RDS Blue/Green deployments:**', 'Costs',
     'rds-001 / rds-003 skip the databases of an RDS Blue/Green deployment not switched over'),
    ('audit --profiles json / csv prints the pricing basis',
     '`audit --profiles` names the pricing basis in every output', 'Messages',
     '`audit --profiles --output json|csv` prints the "Pricing basis:" line once on stderr'),
    # lot 163 review (audit 41)
    ('rds-002 skips the green copies of Blue/Green deployments',
     'rds-002 skips the green ones and judges the blue ones', 'Costs',
     'rds-002 its green copies'),
    ('an idle green copy of an INVALID_CONFIGURATION deployment is reported',
     'its idle green copy is reported with', 'Costs',
     'an idle green copy of a deployment in `INVALID_CONFIGURATION` is reported, with the action'),
    ('Blue/Green unreadable: engines without Blue/Green still judged',
     'Oracle, SQL Server, Db2, RDS Custom and Multi-AZ DB clusters, which have no Blue/Green deployment',
     'Costs', '(Oracle, SQL Server, Db2, RDS Custom and the\n    instances of a Multi-AZ DB cluster, which have no Blue/Green deployment, still are)'),
    # lot 165 (audit 41)
    ('save_to: an Egyptian hieroglyph format control around a segment is refused (Unicode 17.0 tables)',
     'save_to rules the same on every Python', 'Exit codes',
     'the Egyptian hieroglyph format controls (U+13439–1343F) around a segment count as invisible'),
    ('a save_to that is not UTF-8 exits 2 (1 in kosty.yaml) before the credentials, not a traceback',
     'A save_to that is not UTF-8', 'Exit codes', '2 (1 in kosty.yaml): a save_to that is not UTF-8 text'),
    ('save_to "~/reports" with HOME on a hung share times out',
     '`~` on a network share', 'Config', 'With HOME on a network\n    share, the network path timeouts apply'),
    ('kosty.yaml on a hung network share: a configuration error after 10 s',
     'kosty.yaml on a network share', 'Exit codes',
     '1: kosty.yaml (`--config-file`, `./kosty.yaml`, `~/.kosty/config.yaml`) on a network share'),
    ('a single run\'s report not saved after a timeout says it may be incomplete',
     '"Report not saved" after a timeout, single run', 'Messages',
     "adds \"; a report being written may be incomplete\n    or lack its .sha256\", as `audit --profiles`"),
    # lot 164 (audit 41): changes the notes missed, stated against 3.13.0
    ('iam-012: aws:PrincipalAccount pins no web identity / SAML caller (no finding in 3.13.0)',
     '`aws:PrincipalAccount`, whose value in such a request is not documented, pin nothing there',
     'Security', '`aws:PrincipalAccount` alone is CRITICAL (no finding in 3.13.0: more findings)'),
    ('iam-012: an error in one trust statement no longer skips the next ones',
     'iam-012 and an error in one trust statement', 'Security',
     "An error judging one statement\n    is recorded and the role's next statements are still judged"),
    ('ebs-007 new risk text', 'ebs-007:** "Oversized — consider smaller volume or downgrade type"',
     'Findings that change', "ebs-007's risk text says how to shrink the volume"),
    ('sagemaker-002 risk text names its price basis', "sagemaker-002's dollar figure names its basis",
     'Findings that change', "sagemaker-002's names the price\n    basis"),
    ('a check raising a BaseException fails alone (exit 1, report written)',
     'a check raising `GeneratorExit`', 'Exit codes',
     '1: a check calling `sys.exit()` or raising `GeneratorExit`'),
    ('a check calling sys.exit() fails alone',
     'check calling `sys.exit()` fails alone instead of ending the scan', 'Exit codes',
     'it ended the scan, with no report'),
    # lot 166 (audit 42)
    ('rds-009 judges Neptune on its DB cluster, one finding per cluster (3.13.0: per instance)',
     "rds-009 reads a Neptune cluster's encryption", 'Findings that change',
     "rds-009 reads a Neptune instance's encryption on\n  its DB cluster and reports an unencrypted Neptune cluster once"),
    ('iam-018 reports a role writing its own policies, CreatePolicyVersion on an attached policy',
     "iam-018: one's own role and attached policies", 'Security',
     'iam-018 reports a role allowed `iam:PutRolePolicy` / `iam:AttachRolePolicy` on its own\n    ARN'),
    ('secretsmanager-002 skips the secrets of services without managed rotation',
     'secretsmanager-002 and secrets managed by another service', 'Findings that change',
     'secretsmanager-002 skips the secrets another service manages'),
    # lot 166 review
    ('iam-018: four patterns for removing / replacing / rewriting one\'s own permissions boundary',
     "iam-018: one's own permissions boundary, and `NotResource` Denies on oneself", 'Security',
     'iam-018 has four more patterns (25; its description said 21)'),
    ('iam-018: a Deny NotResource leaving out one\'s own user removes the own-user escalation',
     'now removes the grants on oneself', 'Severity and scope',
     'not under a Deny that reaches that user, `NotResource` form included'),
    # lot 167 (audit 42)
    ('the "Config:" line of the credentials no longer looks kosty.yaml up again (no hang, no traceback)',
     'The "Config:" line no longer looks kosty.yaml up again', 'Exit codes',
     'Once read, the file is not touched again'),
    ('configuration warnings no longer stat kosty.yaml (a hung share hung kosty)',
     'Configuration warnings touch no file', 'Exit codes',
     'a share that stops\n    answering after the read no longer stops the run'),
    ('a profile name that is not UTF-8 exits 1 before the credentials',
     'A profile name that is not UTF-8', 'Exit codes',
     '1: a profile name that is not UTF-8 text'),
    ('a config file that cannot be looked for (~/.kosty, --config-file dir) exits 1',
     'A configuration file kosty cannot look for', 'Config',
     'A configuration file kosty cannot look for in `~/.kosty` or in the directory of\n    `--config-file` (no `x` permission) is a configuration error, exit 1'),
    # lot 167 review 2 (audit 42)
    ('an unsearchable current directory still holds no kosty.yaml, now with a warning',
     'in a current directory kosty cannot search are still taken for absent, as in\n  3.13.0', 'Config',
     'A current directory kosty cannot search still holds no `./kosty.yaml`, as\n    in 3.13.0, now with a warning on stderr'),
    ('rds-001 / rds-002: a reader smaller in vCPUs and memory than another of its tier is no failover target',
     'The largest Aurora reader of a tier is the failover target', 'Costs',
     'a reader with fewer vCPUs and less memory than another of its tier'),
    ('lb-001 static listeners: the change against 3.13.0 is target groups attached or authenticate-*',
     '3.13.0 already skipped those without a\n  target group', 'Findings that change',
     '(3.13.0\n  skipped it only without any target group and without such an action)'),
    # lot 167 review (audit 42)
    ('rds-001 / rds-002: a Serverless v2 reader of tier 0 / 1 counts as its writer up to MaxCapacity',
     'up to "the maximum ACU value specified for the cluster"', 'Costs',
     "counts as its writer up to the cluster's `MaxCapacity`"),
    # lot 168 (audit 43)
    ("iam-018: a boundary and an identity grant on oneself must meet on the same resource",
     'iam-018: a permissions boundary meets a grant on oneself on the same resource', 'Security',
     'Under a permissions boundary, only when the boundary allows the write on that same ARN or\n    policy'),
    ("iam-018: a write onto oneself capped by the boundary is no path",
     'iam-018: a permissions boundary caps a write onto oneself', 'Severity and scope',
     'Under a permissions boundary it is one only\n    when the boundary allows that write on that user too and admits more than the user has'),
    ("iam-018: Put*PermissionsBoundary guarded by iam:PermissionsBoundary sets only the named policies",
     'iam-018: a boundary that may be set only to named policies', 'Security',
     'allowed only\n    with an `iam:PermissionsBoundary` condition naming some policies'),
    # lot 168 review (audit 43)
    ("iam-018: a policy another principal holds too is not capped by one's boundary",
     'A policy that another principal holds too', 'Security',
     'is reported whatever the boundary\n    admits'),
    # lot 169 (audit 43)
    ('a report, CSV sibling or .sha256 that is a symbolic link is refused; every file is confined',
     'Every report file is confined, none written through a symbolic link', 'Exit codes',
     '1: a report, CSV or `.sha256` whose name is a symbolic link'),
    ('a kosty.yaml that exists but cannot be followed exits 1 (3.13.0: absent / not found)',
     'A kosty.yaml that is there but cannot be followed', 'Config',
     'A `kosty.yaml` that is there but cannot be followed'),
    ('CSV cells starting with a full-width formula character get the leading quote',
     'Full-width formula characters in CSV cells', 'Reports',
     'A CSV cell starting with a full-width'),
    ('--days above 36500 exits 2 (456-36500 accepted, as in 3.13.0)',
     '`--days` has a maximum', 'Exit codes', '2: `--days` above 36500 (100 years)'),
    ('kosty.yaml day thresholds above 36500 exit 1',
     'and so\n  do the kosty.yaml thresholds', 'Config', 'are at most 36500\n    (exit 1 above it)'),
    ('rds-001 / rds-002: a Serverless v2 reader is at least its MinCapacity',
     'Aurora Serverless v2 MinCapacity', 'Costs',
     'a Serverless v2 reader of any tier is at least its\n    `MinCapacity`'),
    # lot 169 review (audit 43)
    ('a CloudWatch window above 455 days reads 455 days, with a warning (more resources judged)',
     'is clamped to\n  455 days', 'Costs', 'A CloudWatch window above 455\n    days'),
    ('a hard link or a FIFO at a report / .sha256 name is refused',
     'A hard link of another file\n  or a FIFO at a report', 'Exit codes',
     'a hard link of another file or\n    not a regular file (a FIFO) is not written'),
    ('audit --profiles: save_to_allow_outside counts for ./output, checked before the scan',
     'ignored\n  `save_to_allow_outside: true`', 'Exit codes', '(`./output`) included,\n    checked before the scan'),
    ('a refused .sha256 after the report was written says "saved without its .sha256"',
     'saved without its .sha256: ...". A threshold', 'Exit codes', 'saved without its .sha256: ...".'),
    # lot 170 (audit 44)
    ('bedrock-011 / bedrock-012 query in seconds (they never found anything)',
     'bedrock-011 / bedrock-012 never queried the right period', 'Costs',
     'bedrock-011 / bedrock-012 (`--deep`) query the right period'),
    # lot 171 (audit 44)
    ('iam-018: a guarded Put*PermissionsBoundary counts a named policy the principal may rewrite or create',
     'iam-018: a named boundary the principal may rewrite or create', 'Security',
     'create it (`iam:CreatePolicy` on its ARN) when the\n    account has no such policy'),
    ('iam-018: lifting a boundary that blocks a write on a shared boundary policy is a path',
     'iam-018: lifting a boundary that blocks a write on a shared boundary policy', 'Security',
     'unlocks a write on a\n    boundary policy another principal holds too'),
    ('iam-018: identity and boundary grants whose resources cannot meet are no path (fewer findings)',
     'iam-018: identity and boundary grants that meet no resource', 'Security',
     'whose Resource patterns cannot match one same ARN'),
    ('iam-018: an unreadable AWS-managed boundary is ignored, the error recorded (more findings)',
     'iam-018: an unreadable AWS-managed boundary', 'Security',
     '(3.13.0 read it as a boundary allowing nothing: more findings)'),
    # lot 171 review (audit 44)
    ('iam-008 / bedrock-004: an unreadable AWS-managed boundary no longer hides an admin / AI grant',
     'iam-008 (admin without MFA) and bedrock-004 (shadow\n  AI) read boundaries the same way', 'Security',
     'hides an administrator from iam-008 (admin without MFA) nor an AI grant from bedrock-004'),
    # lot 172 (audit 44)
    ('a link / hard link / FIFO at a name an explicit --save-to writes is refused before the scan',
     'are checked before the scan with the write\'s rules', 'Exit codes',
     '1, before the scan: with an explicit report name'),
    ('a .sha256 failing after its report says "saved without its .sha256", a stale one named',
     'Any failure of the `.sha256`\n  after its report now says', 'Exit codes',
     'adding what is left at\n    that name'),
    ('audit --profiles tries every file and lists each failure',
     'Every file is\n  tried now and each failure listed', 'Exit codes',
     'no longer\n    stops the other writes'),
    # lot 173 (audit 45)
    ('bedrock-012 reports only models with batch inference, non-streaming calls (fewer findings)',
     'bedrock-012 reported models without batch inference', 'Costs',
     'bedrock-012 reports only the\n    models the Bedrock user guide lists as supporting batch inference'),
    ('bedrock-011 judges the model behind an application inference profile (more findings)',
     'bedrock-011 missed models behind an application inference profile', 'Costs',
     'bedrock-011\n    judges the model behind an application inference profile'),
    ('bedrock-011 / bedrock-012 warn on S3-only invocation logging, exit code unchanged',
     'bedrock-011 / bedrock-012 with logging to Amazon S3 only', 'Messages',
     'warn when Bedrock invocation logging goes to Amazon S3\n    only'),
    # lot 174 (audit 45)
    ('a .sha256 left in place is said to still match, not to match, or not rewritten',
     'the note says\n  "still matches it"', 'Exit codes',
     '"the <name>.sha256 left there still matches it" (the report rewritten byte for\n    byte)'),
    ('per-command savings are whole cents adding up to the total (a row may change by a cent)',
     'The cents are now attributed by largest remainder', 'Reports',
     'are whole cents adding up exactly to the total'),
    ('audit --profiles validates ./output (writable) before the scan; a link loop exits 1',
     '`./output` is validated as a save_to is now', 'Exit codes',
     '`audit --profiles` without save_to validates `./output` as a save_to\n    is'),
    # lot 174 review
    ('savings totals added left to right on every Python (a cent off 3.13.0 on Python 3.12+)',
     'is added left to right as the dashboard adds it', 'Reports',
     'Every savings total is added left to right, on every Python and on the dashboard'),
    # lot 175 (audit 45)
    ('iam-018 reads policy variables in resources (more findings, ${*} literal: fewer)',
     'iam-018: policy variables in resources (lot 175)', 'Security',
     'iam-018 reads policy variables in resources'),
    ('StringLike aws:SourceArn with a wildcard before the account pins nothing (more public findings)',
     'StringLike on ARN keys (lot 175)', 'Security',
     'no longer pins the caller (only S3 access\n    point, SNS topic and SQS queue ARNs keep it)'),
    ('a named boundary whose friendly name another policy has is not creatable (fewer findings)',
     'iam-018: a named boundary whose name is taken (lot 175)', 'Security',
     '(no policy of that friendly name, under any path, in any case)'),
    ('public exposure: no protection that holds is CRITICAL Exposed & Unprotected (was HIGH)',
     'Public exposure rating (lot 175)', 'Severity and scope',
     'Public exposure counts only the protections that hold'),
    ('rds-014 skips RDS Custom (fewer findings)',
     'rds-014 and RDS Custom (lot 175)', 'Severity and scope',
     'rds-014 skips RDS Custom'),
    ('bedrock-005 / sagemaker-005: FIPS endpoints count, unusable endpoints do not',
     'bedrock-005 / sagemaker-005 endpoints (lot 175)', 'Severity and scope',
     'bedrock-005 / sagemaker-005 count a FIPS endpoint'),
    # lot 175 review (audit 45): variables only in Version 2012-10-17 documents is no change from
    # 3.13.0 (which did not model own-user / own-policy grants): a bullet only, no upgrade note
    # lot 176 (audit 46)
    ('public exposure rates only access restrictions (encryption, HTTPS ... not rated): severities change',
     'Public exposure: only access restrictions are rated (lot 176)', 'Severity and scope',
     'Public exposure rates only the entries that restrict who can reach or use a resource'),
    ('public exposure: EC2 behind closed security groups carries "SG restricted"',
     'Public exposure: EC2 behind closed security groups (lot 176)', 'Severity and scope',
     'carries "SG restricted ✓"'),
    ('public exposure: a REST API never deployed is not reported',
     'A REST API\n  with no stage is not reported', 'Severity and scope',
     'A REST API never deployed (no stage) is no longer reported'),
    ('public exposure: a NONE Lambda URL is reported only when its policy grants it to everyone',
     'Public exposure: Lambda function URLs and their resource policy (lot 176)', 'Severity and scope',
     'reports a Lambda function URL with AuthType NONE only when'),
    ('cloudtrail-001 risk text names the Event history',
     'cloudtrail-001 wording (lot 176)', 'Severity and scope',
     "cloudtrail-001's risk text without a logging trail names the CloudTrail Event history"),
    ('iam-001: inline / customer-managed admin roles CRITICAL, bounded / denied AdministratorAccess HIGH',
     'iam-001: admin roles (lot 176)', 'Security',
     'iam-001 calls a role "admin" (CRITICAL "Unused admin role") by iam-008\'s test'),
    ('public exposure: load balancers rated on their security groups, CloudFront on signed URLs',
     'Public exposure: load balancer security groups, CloudFront signed URLs (lot 176)', 'Severity and scope',
     'Load balancers are rated on their security groups against their listener ports'),
    ('public exposure: AWS_IAM Lambda URL granted to * is CRITICAL (was INFO)',
     'Public exposure and iam-001 / iam-009, review of lot 176', 'Severity and scope',
     'An AWS_IAM URL whose policy grants'),
    ('public exposure: OpenSearch without access policy rated restricted',
     'an OpenSearch domain without an\n  access policy had no access-policy entry', 'Severity and scope',
     'an OpenSearch domain without an access policy carries'),
    ('public exposure: AWS_IAM Lambda URL with an unreadable policy is HIGH (was INFO)',
     'when that policy cannot\n  be read, "Auth AWS_IAM ✓" stays', 'Severity and scope',
     'one whose policy cannot be read is HIGH'),
    ('iam-009: credential-issuing reads HIGH (were LOW)',
     'iam-009: credential-issuing reads (lot 176)', 'Security',
     # lot 182: one generated note lists every LOW -> HIGH change of iam-009 since 3.13.0
     # (lot 188: regenerated, 250 actions: + inspector2:BatchGetCodeSnippet, - iot:GetPackageVersion, -
     # agent-registry:BatchGetDiscoverableRegistryRecord)
     'iam-009 rates these 250 Get / BatchGet actions on every resource HIGH "sensitive reads"'),
    # lot 177 (audit 46)
    ('--profiles: profiles pricing no resource in common total the sum of their lines',
     '`audit --profiles` total and lines (lot 177)', 'Reports',
     'Profiles that price no resource in common are added\n    as in 3.13.0'),
    ('invalid AWS_RETRY_MODE / AWS_MAX_ATTEMPTS / profile retry settings: exit 1 before the scan',
     'Invalid retry settings (lot 177)', 'Config',
     'is a configuration error (exit 1) before\n    the scan'),
    ('the dashboard writes every amount as the CLI does ($0.125: $0.12, it showed $0.13)',
     'Dashboard amounts as the CLI writes them (lot 177)', 'Reports',
     'a finding of $0.125\n    reads $0.12 in both'),
    # lot 178 (audit 47)
    ('ebs-001 / ec2-001 price EBS Adaptive volumes by IOPS / throughput, Multi-AZ volumes at Multi-AZ prices',
     'EBS Adaptive and Multi-AZ volumes (lot 178)', 'Costs',
     'ebs-001 / ec2-001 price EBS Adaptive volumes (`gp3a`, `io2a`) by their provisioned IOPS'),
    ('io2 IOPS above 64,000 at $0.03185 (was $0.032)',
     "io2's IOPS above 64,000 cost\n  $0.03185", 'Costs',
     'io2 IOPS above 64,000 cost $0.03185'),
    ('rds-001 to rds-004 price RDS for PostgreSQL at its own rates (4% to 9% more)',
     'RDS for PostgreSQL prices (lot 178)', 'Costs',
     'RDS for PostgreSQL and Db2 are priced at\n    their own rates'),
    # lot 178 review
    ('rds-001 to rds-004 price Db2 and Oracle bring-your-own-license at their own rates',
     'RDS for Db2 and Oracle prices (lot 178)', 'Costs',
     'Oracle bring-your-own-license\n    too (up to 7% below)'),
    ('RDS Custom for Oracle and RDS Custom for SQL Server bring-your-own-media get a "price differs" note',
     'SQL Server bring-your-own-media and RDS Custom for Oracle ("price differs"', 'Costs',
     'RDS Custom for Oracle, and RDS Custom for SQL Server bring-your-own-media, say their price differs'),
    # lot 178 review 2
    ("rds-002 without orderable classes: each engine's smallest sizes from the price list",
     'rds-002 smallest classes (lot 178)', 'Costs',
     'rds-002 no longer downsizes a class to one its engine does not offer'),
    ('every Single-AZ class of the MySQL / PostgreSQL price list priced (122 said "price unknown")',
     'RDS classes priced (lot 178)', 'Costs',
     'every Single-AZ class of the MySQL / PostgreSQL price list is priced'),
    ('s3-001 skips a bucket holding incomplete multipart uploads (fewer findings)',
     's3-001 and incomplete multipart uploads (lot 178)', 'Costs',
     's3-001 no longer reports a bucket holding incomplete multipart uploads'),
    # lot 179 (audit 47)
    ('iam-008 / iam-018 without the IAM snapshot read the permissions boundary (bounded admins not HIGH / CRITICAL)',
     'iam-008 / iam-018: the permissions boundary without GetAccountAuthorizationDetails (lot 179)', 'Security',
     'iam-008 and iam-018 without GetAccountAuthorizationDetails read the permissions boundary'),
    ('iam-009: Get actions returning secrets or stored data are HIGH (were LOW)',
     'iam-009: Get actions that return secrets or stored data (lot 179)', 'Security',
     '`elasticmapreduce:GetClusterSessionCredentials`'),
    ('cloudtrail-001: a CloudTrail Lake event data store makes the finding MEDIUM / HIGH (was CRITICAL)',
     'cloudtrail-001 and CloudTrail Lake (lot 179)', 'Severity and scope',
     "cloudtrail-001 without a logging trail reads the region's CloudTrail Lake event data stores"),
    ('public exposure: a wide public CIDR (0.0.0.0/1) is open to the internet, not "SG restricted"',
     'Public exposure: wide public CIDRs (lot 179)', 'Severity and scope',
     'an RDS or Redshift group admitting one is "SG … open to wide public CIDR … ✗"'),
    # lot 180 (audit 47)
    ('role_arn: an invalid AWS_RETRY_MODE / attempts was "Failed to assume role", exit 3 in 3.13.0',
     'AssumeRole STS client refused it: "Failed to assume role", exit 3', 'Config',
     'kosty.yaml `role_arn` (its AssumeRole STS client read the settings): "Failed to assume role", exit 3'),
    ('role_arn: an invalid profile retry_mode, or invalid attempts under max_retries, now scans (3.13.0: exit 3)',
     "for `[default]`'s or the `aws_profile`'s `retry_mode`", 'Config',
     "`[default]`'s `max_attempts`) under `max_retries`: those two now scan"),
    ('a ~/.aws/config role profile: an invalid retry_mode / attempts under max_retries now scan (3.13.0: exit 1)',
     '~/.aws/config role profile (every check failing, exit 1)', 'Config',
     '`retry_mode` of the profile and for invalid attempts under `max_retries`: those two now scan'),
    ('an SSO profile: an invalid retry_mode / attempts under max_retries now scan (3.13.0: every check failing)',
     'with an SSO profile and a ~/.aws/config role profile', 'Config',
     'an `aws_profile` naming an SSO profile (`sso_start_url` or `sso_session`): every check failing (exit 1)'),
    ('--organization: an invalid profile retry_mode / attempts under max_retries now scan (3.13.0: exit 1)',
     'with `--organization` (its access validation, exit 1); and one containing', 'Config',
     'an invalid profile `retry_mode` and invalid attempts under `max_retries` included: those two now scan'),
    ('invalid attempts under max_retries are ignored (3.13.0 failed on SSO / role / --organization paths)',
     'are not read (nor checked) when kosty.yaml sets `max_retries`', 'Config',
     'invalid attempts botocore does not read (kosty.yaml sets `max_retries`) are ignored'),
    ('an error code name in AWS_RETRY_MODE / attempts: exit 3 in 3.13.0 ("expired or unusable")',
     'exited 3 everywhere, as expired credentials', 'Config',
     'such as `AWS_RETRY_MODE=ExpiredToken` or `retry_mode = ExpiredToken`: exit 3 on every'),
    ('--profiles: a configuration error naming an error code exits 1, not 3',
     '`--profiles`: configuration errors are not credential failures (lot 180)', 'Exit codes',
     'a profile that fails on its configuration (every region excluded, a refused retry setting)'),
    ('an AWS error message quoting ExpiredTokenGuard / ExpiredTokenCleanup: 4 / 0, not 3',
     'Names in AWS error messages (lot 180)', 'Exit codes',
     'service control policy `ExpiredTokenGuard` in an UnauthorizedOperation: 4'),
    ('--profiles: an organization scan denied with a message naming ExpiredTokenGuard: 4, not 3',
     'a profile\n  whose organization scan could not start', 'Exit codes',
     'with `--profiles`, an organization scan denied that way: 4'),
    # lot 181 (audit 48)
    ('rds-001 to rds-004 price SQL Server Developer Edition / bring-your-own-media and Oracle SE2 licence-included',
     'SQL Server and Oracle licence prices (lot 181)', 'Costs',
     'rds-001 to rds-004 price SQL Server Developer Edition'),
    ('SQL Server on the unbundled families: instance price plus licence fees per vCPU (Windows, SQL Server)',
     'plus per vCPU of the instance the Windows\n  licence ($0.046 an hour', 'Costs',
     'SQL Server is priced with those fees: Windows ($0.046 per vCPU-hour'),
    ('Multi-AZ SQL Server: the instance and Windows fee twice, the SQL Server licence once (rds-001 to rds-004)',
     'counts the instance twice and the licence fees once', 'Costs',
     'Multi-AZ counts the\n    instance and its Windows fee twice'),
    ('rds-002 never reports a negative saving; a dearer smaller class is "costs more ...: no saving"',
     'no RDS check reports a negative saving', 'Costs',
     'never reports a negative saving ("costs more ...: no saving")'),
    ('rds-002 no longer downsizes a Standard Developer db.x2m.xlarge (fewer findings)',
     "rds-002: SQL Server Standard Developer's smallest classes (lot 181)", 'Costs',
     'rds-002 no longer downsizes a SQL Server Standard Developer `db.x2m.xlarge`'),
    ('rds-002: a smaller class at the same price is "costs the same", no saving',
     'rds-002: a smaller class at the same price (lot 181)', 'Costs',
     'costs the same is reported with no saving, the risk saying so'),
    # lot 182 (audit 48)
    ('iam-009: 124 more Get / BatchGet actions returning secrets, environment, code or data are HIGH',
     'iam-009: the Get sweep redone (lot 182)', 'Security',
     '`amplifybackend:GetBackendAuth`, `wickr:GetOidcInfo`'),
    ('iam-009: earlier lots made kinesis / athena / codecommit / ec2 / dynamodb / lambda reads HIGH',
     'more data reads (DynamoDB GetRecords, Lambda configuration, log records) as sensitive', 'Security',
     '`kinesis:` GetRecords'),
    ('iam-009: customer-managed copies of AWS-managed read-only policies newly HIGH',
     'iam-009: the Get sweep redone (lot 182)',
     'Security', 'AmazonKinesisVideoStreamsReadOnlyAccess, AmazonOmicsReadOnlyAccess'),
    ('cloudtrail-001: the risk text names an organization event data store',
     "cloudtrail-001 in an organization's member account (lot 182)", 'Severity and scope',
     'it names an organization\n    event data store, which member accounts cannot see'),
    ('an `aws login` session ending mid-scan: exit 3, checks stopped (3.13.0: 1 / 0)',
     '`aws login` sessions ending mid-scan (lot 182)', 'Exit codes',
     '3: an `aws login` session that ends or cannot be refreshed during the scan'),
    ('an AWS answer quoting another credentials answer: judged by its own code (3.13.0: 3)',
     'Exit codes: an AWS answer quoting another (lot 182)', 'Exit codes',
     'an AWS error whose message quotes another AWS answer of a credentials code'),
    ('a botocore error without an AWS answer naming a code in its URL: 5 / 0 (3.13.0: 3 or 4)',
     'Exit codes: botocore errors by their type (lot 182)', 'Exit codes',
     'a botocore error without an AWS answer (ConnectionClosedError, ReadTimeoutError,'),
    ('a profile retry_mode = ExpiredToken exited 3 in 3.13.0 on every path; it now scans',
     '`retry_mode = ExpiredToken`) on every path (exit 3, lot 182', 'Config',
     'such a profile `retry_mode` now scans, with the warning'),
    ('rds-001 / rds-002: db.m6g / db.r6g / db.r6i / db.t4g prices, 3.13.0 up to 6.9% too high (lot 185 recomputed)',
     '**Costs:** db.m6g / db.r6g / db.r6i / db.t4g prices', 'Costs',
     '26 `db.m6g` / `db.r6g` / `db.r6i` / `db.t4g` classes'),
    # lot 183 (audit 48)
    ('kosty run from a zip exits 1 (3.13.0: no check loaded, "No issues found", exit 0)',
     'kosty run from a zip archive (lot 183)', 'Exit codes',
     '1: kosty run from a zip archive (zipapp, pex, a zip on `PYTHONPATH`)'),
    ('a scan / service with no check loaded exits 1, not "No issues found"',
     'A scan that loaded no check at all is a loader error too', 'Exit codes',
     'a per-service command (or `kosty ai audit`) whose service has no check loaded'),
    ('an unreadable plugin file: a loader error, the scan runs (3.13.0: traceback)',
     'Unreadable plugin file (lot 183)', 'Exit codes',
     '1 without a traceback: a plugin file kosty cannot read'),
    ('STS throttled / unreachable at startup: exit 5 before the scan (3.13.0: after it)',
     'STS throttled at startup (lot 183)', 'Exit codes',
     '5 before the scan: AWS STS throttled, failing or unreachable at startup'),
    ('a startup STS throttling burst beyond the configured retries exits 5 (3.13.0 scanned on)',
     'A throttling burst that outlasts\n  the configured retries', 'Exit codes',
     '5: a short STS throttling burst at startup that outlasts the configured retries'),
    ('Docker image botocore 1.44.19: Multi-AZ EBS volumes priced as such in the image',
     'The image\'s boto3 / botocore go from 1.44.15 to 1.44.19', 'Dependencies',
     'The Docker image ships boto3 / botocore 1.44.19 (3.13.0\'s: 1.44.15)'),
    # lot 184 (audit 49)
    ('iam-009: apigateway:GET on /usageplans/*/keys, /apikeys* ...: HIGH (3.13.0: no finding)',
     'iam-009: API Gateway keys under every resource pattern (lot 184)', 'Security',
     '`apigateway:GET` on a resource pattern covering every API key'),
    ('iam-009: 61 more Get / BatchGet actions with a "sensitive" member are HIGH (embed URLs, join tokens ...)',
     'iam-009: every "sensitive" member of a Get answer reviewed (lot 184)', 'Security',
     'an attendee\'s join token read with\n    `chime:GetAttendee`'),
    ('iam-009: a customer-managed copy of AmazonWorkSpacesThinClientReadOnlyAccess is newly HIGH',
     'A customer-managed copy of AmazonWorkSpacesThinClientReadOnlyAccess', 'Security',
     'AmazonWorkSpacesThinClientReadOnlyAccess'),
    ('credentials refreshed but still expired mid-scan: exit 3, checks stopped (3.13.0: 1)',
     'Credentials refreshed but still expired mid-scan (lot 184)', 'Exit codes',
     '3: credentials that a refresh hands back already expired during the scan'),
    ('startup: expired credential_process / aws login credentials exit 3, Sign-In 5xx exits 5 (3.13.0: 1)',
     'The startup exit codes the audit 49 harness measured against 3.13.0', 'Exit codes',
     '3 at startup: a credential_process that returns credentials already expired'),
    # lot 185 (audit 49)
    ('rds-002: the largest smaller class the engine and licence model offer (3.13.0: the next size)',
     'rds-002: the smaller classes an engine and licence model offer (lot 185)', 'Costs',
     'rds-002 moves an instance to the largest smaller class of its family that its engine'),
    ('rds-002: a class several sizes down only while the scaled CPU stays below twice the threshold',
     'stays below twice the threshold (the\n  most the next size, half, could reach)', 'Costs',
     'A class several sizes down (not the family\'s\n    next size) is suggested only while'),
    ('Multi-AZ SQL Server: the standby Windows fee is billed (rds-001 to rds-004, rds-004 $394.20)',
     'Multi-AZ SQL Server: the standby\'s Windows licence fee (lot 185)', 'Costs',
     '$259.88 + $134.32 = $394.20'),
    ('sg-003: a group another group\'s rules reference is not reported (fewer findings)',
     'sg-003: groups other groups reference (lot 185)', 'Costs',
     'sg-003 no longer reports a security group that a group in use references'),
    # lot 186 (audit 49)
    ('kosty.yaml aliases expanding beyond 1,000,000 values / 100,000,000 characters, or recursive: exit 1',
     'YAML aliases in kosty.yaml (lot 186)', 'Config',
     'kosty.yaml YAML aliases (`*name`) that add more than 1,000,000 values or 100,000,000'),
    ('config errors: a list where a text is expected named by type, values cut, 20 per kind',
     'kind of error is listed 20 times at most', 'Config',
     'list each kind of error 20 times at most'),
    ('a malformed HTTP(S)_PROXY: exit 1 before the scan (3.13.0: every check failed; role_arn: 3)',
     'Proxy variable botocore cannot parse (lot 186)', 'Exit codes',
     '1 before the scan: an `HTTPS_PROXY` / `HTTP_PROXY` botocore cannot parse'),
    ('an unlistable plugin directory: "Unreadable plugin directory", exit 1 (3.13.0: "No issues found", exit 0)',
     'Unreadable plugin directory (lot 186)', 'Exit codes',
     '1: a plugin directory kosty cannot list is "Unreadable plugin directory: <dir>": 3.13.0\n'
     '    silently did not run its checks'),
    # lot 187 (audit 50)
    ('sg-003: a group referenced only by unused groups is reported (as in 3.13.0; lot 185 hid it)',
     'sg-003: groups referenced only by unused groups (lot 187)', 'Costs',
     'A group referenced only by unused groups (two unattached groups'),
    ('rds-002: a Multi-AZ DB cluster\'s instances move to a class offered for Multi-AZ DB clusters',
     'rds-002: the instances of a Multi-AZ DB cluster (lot 187)', 'Costs',
     'for Multi-AZ DB clusters, for a cluster\'s instances'),
    ('sg-001 names every admin port open (3.13.0: the first open rule\'s); sg-002 all-traffic halves "All traffic"',
     'sg-001: every admin port open; sg-002: all traffic through several rules (lot 187)', 'Security',
     'sg-001 names every admin port a group opens to the internet'),
    # lot 188 (audit 50)
    ('every HTTP(S)_PROXY botocore would use parsed: exit 1 before the scan (3.13.0: the checks failed, 0 / 1)',
     'Every proxy variable checked, its user info never shown (lot 188)', 'Exit codes',
     '1 before the scan: every proxy variable botocore reads'),
    # review of lot 188
    ('a proxy NO_PROXY bypasses for every AWS endpoint is not checked (as 3.13.0)',
     "`NO_PROXY` bypassing every one of them (`*`,\n  `.amazonaws.com`) leaves the proxy unused", 'Exit codes',
     'a proxy `NO_PROXY` bypasses for all of them\n    (`*`, `.amazonaws.com`) is never used and not checked'),
    ('a line break in the access key / session token: exit 3 with a hint, never shown (3.13.0: 1, 5a33305: 5)',
     'A line break in the access key or session token (review of lot 188)', 'Exit codes',
     'a line break or invalid character in the access key or session token'),
    ('HTTPClientError counts as AWS not reached: exit 5 (3.13.0: 1 for a failed check, 0 contained)',
     "HTTPClientError, botocore's wrapper of an exception of the HTTP client", 'Exit codes',
     '5: a check that failed with HTTPClientError'),
    ('new permission cloudfront:ListDistributionTenantsByCustomization (waf-001)',
     'New permission: `cloudfront:ListDistributionTenantsByCustomization`', 'New IAM permissions',
     '`cloudfront:ListDistributionTenantsByCustomization`'),
    ('waf-001: a CloudFront ACL an Amplify Gen 3 app or a distribution tenant uses is not reported',
     'waf-001: Amplify Gen 3 apps and distribution tenants (lot 188)', 'Security',
     'waf-001 no longer reports a CloudFront-scope Web ACL an Amplify Gen 3 app'),
    ('waf-004: logging managed by Security Lake / a CloudWatch telemetry rule is logging',
     'waf-004: managed logging (lot 188)', 'Security', 'waf-004 no longer reports a Web ACL whose logging'),
    ('waf-005: rules overridden to Allow reported (more findings)',
     'waf-005 looked for rules overridden to Count only', 'Security',
     'waf-005 also reports a critical managed rule group with rules overridden to Allow'),
    ('apigateway-009: methods without a validating validator reported, named (3.13.0: validator objects)',
     'apigateway-009: methods, not validator objects (lot 188)', 'Security',
     'apigateway-009 reports a REST API whose methods with something to validate'),
    ('ebs-006 / ec2-012: a failed snapshot / AMI is no backup (more findings)',
     'only a completed snapshot and an available AMI count', 'Security',
     'ebs-006 counts only a completed snapshot, ec2-012 only an available AMI'),
    ('ebs-004: a volume of an AWS-managed resource reported, the region goes on (3.13.0: KeyError)',
     'ebs-004: volumes of AWS-managed resources (lot 188)', 'Security',
     'ebs-004 reports a volume attached to an AWS-managed resource'),
    ('acm-001: ACME-origin and Amazon N2 certificates listed (more findings)',
     'acm-001: ACME and Amazon N2 certificates (lot 188)', 'Security',
     'acm-001 lists ACME-origin and Amazon N2 certificates too'),
    ('rds-016: a static rds.force_ssl=1 waiting for a reboot is LOW (3.13.0: no finding)',
     'LOW "SSL/TLS may not be enforced yet"', 'Security', 'rds-016 reports, LOW, a static'),
    ('a proxy variable without host (http://:3128), port 0 or socks5://: exit 1 before the scan',
     'Proxy values urllib3 parses but cannot use (lot 188)', 'Exit codes',
     'So is a value urllib3\n    parses but cannot use: no host (`http://:3128`'),
    ('a refresh failing in botocore.credentials (unparsable Expiration) mid-scan: exit 3 (3.13.0: 1 / 0 / 4)',
     'Credential refresh failures in botocore\'s credentials code (lot 188)', 'Exit codes',
     '3: any other error botocore\'s credentials code raises while it refreshes credentials'),
    ('sg-004: every world-open database port named (finding text)',
     'it names every such rule\'s ports', 'Security',
     'sg-004 names every database port open to the internet, of every rule'),
    # lot 189 (audit 50)
    ('a default report name written by a run of the same second: name_2 ... (3.13.0: overwritten)',
     'Reports of the same second (lot 189)', 'Reports',
     'A default report name already written by a run of the same second is not replaced'),
    ('per-service JSON reports have `regions`, the regions scanned',
     'Per-service JSON reports now record the regions\n  scanned (`regions`', 'Reports',
     'Per-service JSON\n    reports have `regions`, the regions scanned'),
    # lot 190 (audit 51)
    ('ec2-002 / ec2-003: every current-generation type priced (3.13.0: 827 types "price unknown", $0)',
     'EC2 prices: every current-generation instance type (lot 190)', 'Costs',
     'ec2-002 / ec2-003 price every current-generation instance type of the us-east-1 EC2'),
    ('sg-003: a group a Lambda / ECS / RDS / Redshift / EKS / SageMaker configuration names is in use',
     'sg-003: groups held by a resource configuration (lot 190)', 'Costs',
     'sg-003 no longer reports a security group named in the configuration of a Lambda function'),
    # review of lot 190
    ('sg-003: a denied configuration read (policy / SCP) reports no group of the region, exit 4 (3.13.0: 0)',
     'recorded with "sg-003: no group of this region reported', 'Exit codes',
     '4: sg-003 now reads Lambda functions, ECS services'),
    ('sg-001: "(several rules together)" follows only the sources it applies to (finding text)',
     'sg-001: "(several rules together)" names its sources (lot 190)', 'Security',
     'follows only the sources that open a port through several rules'),
    # lot 191 (audit 51)
    ('a character outside printable ASCII in the access key / secret key / session token: exit 3 (3.13.0: 1 / 0)',
     'Invalid characters in the credentials themselves (lot 191)', 'Exit codes',
     'a character outside printable ASCII in the access key, secret\n    key or session token'),
    ('the global STS is a proxy target in the aws partition only, unless an endpoint URL replaces it',
     'Proxy check: the global STS only where botocore calls it', 'Exit codes',
     'in the aws partition, the global STS\n    (`sts.amazonaws.com`, unless an endpoint URL replaces it)'),
    ('a region matching a botocore partition pattern (eusc-de-east-1) is accepted (3.13.0: exit 2 / 1)',
     'Regions of every botocore partition, and their ARNs (lot 191)', 'Config',
     'A region whose name matches the region pattern of one of botocore\'s partitions is accepted'),
    ('ARNs in the partition of their region as botocore resolves it (aws-iso*, aws-eusc)',
     'The partition is now botocore\'s', 'Reports',
     'in the partition of their region as botocore resolves it'),
    ('sg-004: database ports open only through several rules named next to single-rule ports (finding text)',
     'sg-004: a database port open through several rules next to single-rule ports (lot 191)', 'Security',
     'database ports open only through several rules together next to them'),
    ('iam-009: NotAction on named resources MEDIUM; * / iam:* / NotAction on IAM principals HIGH (severity)',
     'iam-009: `NotAction` rated as the wildcard on the same resources (lot 191)', 'Severity and scope',
     'iam-009 rates an Allow `NotAction` as `Action: "*"` on the same resources'),
    # review of lot 191
    ('iam-009: a NotAction "*" (allows nothing) is not reported (3.13.0: HIGH)',
     'A `NotAction` excluding every action (`"*"`, `"*:*"`) allows nothing', 'Severity and scope',
     'a `NotAction "*"`, which allows nothing, is not reported'),
    ('a region name ending with a line break is refused (3.13.0: accepted)',
     'A trailing line break (`us-east-1\\n`) is refused too', 'Config',
     'A region name ending with a line break is refused'),
    # lot 192 (audit 51)
    ('the "could not complete" hint names the cause of the exit code (credentials before permissions)',
     'Warning hint: the cause of the exit code (lot 192)', 'Messages',
     'names the cause of the exit code: "(the AWS\n    credentials failed)" for an exit 3'),
    ('a CA bundle kosty cannot read: exit 5, "check AWS_CA_BUNDLE / ca_bundle / REQUESTS_CA_BUNDLE" (3.13.0: exit 1)',
     'A CA bundle kosty cannot read: check it, not "retry later" (lot 192)', 'Exit codes',
     '5 before the scan: a CA bundle kosty cannot read'),
]


@pytest.mark.parametrize('change, bullet_words, group, notes_words', CHANGES,
                         ids=[c[0] for c in CHANGES])
def test_behaviour_change_is_in_the_upgrade_notes(change, bullet_words, group, notes_words):
    """Bug: exit 5 instead of 0, exit 2 for empty options, lb-002 / lb-003 / rds-001 /
    iam-018 / bedrock-004 / public-exposure changes ... were documented only by a bullet
    further down; the upgrade notes, which a CI owner reads before upgrading, did not
    name them."""
    notes, rest = _notes_and_bullets()
    assert _flat(bullet_words) in _flat(rest), (
        f'no 3.13.1 bullet contains {bullet_words!r} ({change}): update this table')
    groups = _notes_groups(notes)
    assert group in groups, f'the upgrade notes have no "- **{group}:**" list (have {sorted(groups)})'
    assert _flat(notes_words) in _flat(groups[group]), (
        f'3.13.1 upgrade notes, "{group}": missing {notes_words!r} ({change})')


def test_table_markers_are_specific():
    """Each notes marker names one change: two rows sharing one would let a removed line pass."""
    markers = [(c[2], c[3]) for c in CHANGES]
    assert len(markers) == len(set(markers))


# --------------------------------------------------------------------------
# 2. Chronological order of the last audit section
# --------------------------------------------------------------------------

def _thirtieth_bullets():
    section = _section_3131().split('### Thirtieth audit (full)\n', 1)[1]
    return [b for b in re.split(r'\n(?=- )', section) if b.startswith('- ')]


def _index(bullets, start):
    found = [i for i, b in enumerate(bullets) if b.startswith(start)]
    assert len(found) == 1, f'{start!r}: {len(found)} bullets'
    return found[0]


def test_older_bullets_come_before_later_lots():
    """Bug: the s3-010 (lot 117) and RDS prices (lot 120) bullets were pushed after every
    bullet of lots 123-132 (the last ones of the section)."""
    bullets = _thirtieth_bullets()
    kosty_ai = _index(bullets, '- **`kosty ai`:**')                        # lot 118
    s3_010 = _index(bullets, '- **s3-010**')                                # lot 117
    rds_prices = _index(bullets, '- **RDS prices:**')                       # lot 120
    iam_wildcards = _index(bullets, '- **IAM wildcards as IAM reads them:**')   # lot 123
    exit_5 = _index(bullets, '- **Exit code 5 when AWS answered nothing:**')    # lot 132
    assert kosty_ai < s3_010 < rds_prices < iam_wildcards < exit_5
    regions = _index(bullets, '- **kosty.yaml `regions:')                    # lot 132
    assert exit_5 < regions   # later lots append after it


def test_moved_bullets_keep_their_text():
    bullets = [_flat(b) for b in _thirtieth_bullets()]
    assert any(b.startswith("- **s3-010** reads boto3's `MFADelete` key") and
               'SourceIp and port boundaries, assumed sessions).' in b for b in bullets)
    assert any(b.startswith('- **RDS prices:** the storage-optimized families') and
               'about 2.8x one instance), for rds-001 and rds-002.' in b for b in bullets)


# --------------------------------------------------------------------------
# 3. lb-002's description
# --------------------------------------------------------------------------

def test_lb_002_description_covers_a_rule_forwarding_in_clear():
    """Bug: "Find HTTP listeners without HTTPS redirect" did not cover the listener that
    redirects but whose rule forwards in clear, reported since lot 130."""
    from kosty.core.loader import PluginLoader
    from kosty.core.registry import registry
    from tests.conftest import _services_dir
    PluginLoader().load_directory(_services_dir())
    description = registry.get_check('aws-lb-002')['metadata'].description
    assert 'forwarding in clear' in description and 'no redirect' in description

    from kosty.cli.lb_commands import lb_check_no_https
    assert 'forwarding in clear' in lb_check_no_https.help
    for doc in (('docs', 'SERVICES.md'), ('docs', 'CLI_REFERENCE.md')):
        text = _read(*doc)
        assert 'without HTTPS redirect' not in text
        assert 'forwarding in clear' in text
