"""Regression tests for lot 144 (3.13.1): audit 35 security findings — public exposure and
bedrock-010 read access points as s3-009 does, world-open coverage computed over every rule
of a group / every group of an interface, and iam-012 reads a "Deny unless" on the subject."""
import json
from unittest.mock import patch

import pytest

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS


def _quietly(call):
    """Run *call* as the engine does; it must contain no error (a crash swallowed by
    handle_check_error would hide a resource)."""
    from kosty.providers.aws.error_utils import collect_contained_errors
    with collect_contained_errors('lot144', 'us-east-1') as errors:
        result = call()
    assert list(errors.messages) == []
    return result


def _with_errors(call):
    from kosty.providers.aws.error_utils import collect_contained_errors
    with collect_contained_errors('lot144', 'us-east-1') as errors:
        result = call()
    return result, list(errors.messages)


# ==========================================================================
# 1. Public exposure (and bedrock-010): a bucket delegating to a public access point
# ==========================================================================
# The S3 user guide's "delegate access control to access points" bucket policy: not public
# by itself; the access point's own policy opens the data to everyone (audit 35, test_ap.py).
DELEGATING = {'Version': '2012-10-17', 'Statement': [{
    'Effect': 'Allow', 'Principal': {'AWS': '*'}, 'Action': '*',
    'Resource': ['arn:aws:s3:::data', 'arn:aws:s3:::data/*'],
    'Condition': {'StringEquals': {'s3:DataAccessPointAccount': ACCOUNT_ID}}}]}
OPEN_PAB = {'BlockPublicAcls': False, 'IgnorePublicAcls': False, 'BlockPublicPolicy': False,
            'RestrictPublicBuckets': False}
NO_CLOUDFRONT = {'DistributionList': {'Marker': '', 'MaxItems': 100, 'IsTruncated': False, 'Quantity': 0}}


def _access_points(ctl, points, statuses=None, details=None, list_error=None, status_errors=None):
    """Queue ListAccessPoints (or its error) and, for each Internet point, its status / detail."""
    if list_error:
        ctl.add_client_error('list_access_points', list_error,
                             expected_params={'AccountId': ACCOUNT_ID, 'Bucket': 'data'})
        return
    ctl.add_response('list_access_points', {'AccessPointList': [
        {'Name': name, 'NetworkOrigin': origin, 'Bucket': 'data'} for name, origin in points]},
        {'AccountId': ACCOUNT_ID, 'Bucket': 'data'})
    for name, origin in points:
        if origin == 'VPC':
            continue
        if name in (status_errors or {}):
            ctl.add_client_error('get_access_point_policy_status', status_errors[name],
                                 expected_params={'AccountId': ACCOUNT_ID, 'Name': name})
            continue
        public = (statuses or {}).get(name, True)
        ctl.add_response('get_access_point_policy_status', {'PolicyStatus': {'IsPublic': public}},
                         {'AccountId': ACCOUNT_ID, 'Name': name})
        if public:
            ctl.add_response('get_access_point', {
                'Name': name, 'Bucket': 'data', 'NetworkOrigin': origin,
                'PublicAccessBlockConfiguration': (details or {}).get(name, OPEN_PAB)},
                {'AccountId': ACCOUNT_ID, 'Name': name})


def _exposure_s3(points=(('open-ap', 'Internet'),), policy=DELEGATING, bucket_pab=None, account_pab=None,
                 region='us-east-1', expect_points=True, reported=False, **ap):
    """PublicExposureService._check_s3_public on one bucket "data" -> (results, errors, aws).
    *reported*: the bucket is expected in the report (its CloudFront origins are read)."""
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    aws = StubbedAWS()
    ctl = aws.stub('s3control')
    if account_pab is None:
        ctl.add_client_error('get_public_access_block', 'NoSuchPublicAccessBlockConfiguration',
                             expected_params={'AccountId': ACCOUNT_ID})
    else:
        ctl.add_response('get_public_access_block', {'PublicAccessBlockConfiguration': account_pab},
                         {'AccountId': ACCOUNT_ID})
    s3 = aws.stub('s3')
    s3.add_response('list_buckets', {'Buckets': [{'Name': 'data', 'BucketRegion': region}]})
    if bucket_pab is None:
        s3.add_client_error('get_public_access_block', 'NoSuchPublicAccessBlockConfiguration',
                            expected_params={'Bucket': 'data'})
    else:
        s3.add_response('get_public_access_block', {'PublicAccessBlockConfiguration': bucket_pab}, {'Bucket': 'data'})
    if not (bucket_pab or {}).get('IgnorePublicAcls') and not (account_pab or {}).get('IgnorePublicAcls'):
        s3.add_response('get_bucket_acl', {'Grants': []}, {'Bucket': 'data'})
    restricted = (bucket_pab or {}).get('RestrictPublicBuckets') or (account_pab or {}).get('RestrictPublicBuckets')
    if not restricted:
        s3.add_response('get_bucket_policy', {'Policy': json.dumps(policy)}, {'Bucket': 'data'})
    if expect_points:
        _access_points(ctl, list(points), **ap)
    if reported:
        _stub_cloudfront(aws)
    with aws:
        results, errors = _with_errors(lambda: PublicExposureService()._check_s3_public(aws.session, aws.region))
    return results, errors, aws


def _stub_cloudfront(aws):
    aws.stub('cloudfront').add_response('list_distributions', NO_CLOUDFRONT)


def test_public_exposure_reports_a_bucket_behind_a_public_access_point():
    """Bug (audit 35): only the bucket policy was read: the delegating bucket was "not
    public" and dropped, while s3-009 reports it (open-ap's policy opens it to everyone)."""
    results, errors, _ = _exposure_s3(reported=True)
    assert errors == []
    result, = results                                      # observed (3.13.1): []
    assert result['ResourceId'] == 'data' and result['Region'] == 'us-east-1'
    assert 'Access point(s) with a public policy: open-ap ✗' in result['Protections']
    assert 'Account PublicAccessBlock ✗' in result['Protections']
    assert result['severity'] == 'critical'   # lot 175: no protection holds (was high)


def test_public_exposure_names_every_public_access_point_and_skips_the_others():
    points = (('vpc-ap', 'VPC'), ('closed', 'Internet'), ('pub-a', 'Internet'), ('pub-b', 'Internet'),
              ('own-rpb', 'Internet'))
    (result,), errors, _ = _exposure_s3(points, statuses={'closed': False}, reported=True, details={
        'own-rpb': dict(OPEN_PAB, RestrictPublicBuckets=True)})
    assert errors == []
    assert 'Access point(s) with a public policy: pub-a, pub-b ✗' in result['Protections']


@pytest.mark.parametrize('points, kw', [
    ((('vpc-ap', 'VPC'),), {}),                                             # VPC origin: that VPC only
    ((('closed', 'Internet'),), {'statuses': {'closed': False}}),           # S3: not public
    ((('own-rpb', 'Internet'),), {'details': {'own-rpb': dict(OPEN_PAB, RestrictPublicBuckets=True)}}),
    ((), {}),                                                               # no access point
])
def test_public_exposure_access_points_that_open_nothing(points, kw):
    results, errors, _ = _exposure_s3(points, **kw)
    assert results == [] and errors == []


@pytest.mark.parametrize('bucket_pab, account_pab', [
    (dict(OPEN_PAB, RestrictPublicBuckets=True), None),     # the bucket's Block Public Access
    (None, dict(OPEN_PAB, RestrictPublicBuckets=True)),     # the account's
])
def test_public_exposure_block_public_access_covers_the_access_points(bucket_pab, account_pab):
    """As s3-009: RestrictPublicBuckets of the bucket or account applies to its access points
    (no access point is even listed)."""
    results, errors, _ = _exposure_s3(bucket_pab=bucket_pab, account_pab=account_pab, expect_points=False)
    assert results == [] and errors == []


@pytest.mark.parametrize('condition', [
    {'StringEquals': {'s3:DataAccessPointAccount': '999999999999'}},            # another account's
    {'StringEquals': {'s3:DataAccessPointAccount': ACCOUNT_ID, 'aws:PrincipalOrgID': 'o-abc123'}},
    {'StringEquals': {'aws:PrincipalOrgID': 'o-abc123'}},                       # no delegation at all
])
def test_public_exposure_reads_access_points_of_a_delegating_bucket_only(condition):
    policy = {'Statement': [dict(DELEGATING['Statement'][0], Condition=condition)]}
    results, errors, _ = _exposure_s3(policy=policy, expect_points=False)
    assert results == [] and errors == []


@pytest.mark.parametrize('error', ['AccessDenied', 'SlowDown'])
def test_public_exposure_access_point_listing_unreadable_is_recorded_not_reported(error):
    """Review (lot 144): an access point list that cannot be read is no evidence of exposure:
    the error is recorded (the scan says it is incomplete), the bucket is not reported, as
    for an unreadable bucket policy and as s3-009 / bedrock-010 do."""
    results, errors, _ = _exposure_s3(list_error=error)
    assert results == [] and any(error in e for e in errors)


def test_public_exposure_access_point_status_unreadable_alone_is_not_reported():
    results, errors, _ = _exposure_s3((('hidden', 'Internet'),), status_errors={'hidden': 'AccessDenied'})
    assert results == [] and any('AccessDenied' in e for e in errors)
    results, errors, _ = _exposure_s3((('closed', 'Internet'), ('hidden', 'Internet')), statuses={'closed': False},
                                      status_errors={'hidden': 'AccessDenied'})
    assert results == [] and any('AccessDenied' in e for e in errors)


def test_public_exposure_bucket_reported_for_a_public_access_point_notes_the_unknown_ones():
    (result,), errors, _ = _exposure_s3((('pub-a', 'Internet'), ('hidden', 'Internet')),
                                        status_errors={'hidden': 'AccessDenied'}, reported=True)
    assert any('AccessDenied' in e for e in errors)
    assert result['Protections'][1:] == ['Access point(s) with a public policy: pub-a ✗',
                                         'Access point(s) hidden unknown']
    # an access point without a policy (NoSuchAccessPointPolicy) grants nothing: not unknown
    results, errors, _ = _exposure_s3((('nopolicy', 'Internet'),), status_errors={'nopolicy': 'NoSuchAccessPointPolicy'})
    assert results == [] and errors == []


def test_public_exposure_reads_access_points_in_the_buckets_region():
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    aws = StubbedAWS()
    aws.stub('s3control').add_client_error('get_public_access_block', 'NoSuchPublicAccessBlockConfiguration',
                                           expected_params={'AccountId': ACCOUNT_ID})
    regional = aws.stub_regional('s3control', 'eu-west-1')
    _access_points(regional, [('open-ap', 'Internet')])
    s3 = aws.stub('s3')
    s3.add_response('list_buckets', {'Buckets': [{'Name': 'data'}]})
    s3.add_client_error('get_public_access_block', 'NoSuchPublicAccessBlockConfiguration',
                        expected_params={'Bucket': 'data'})
    s3.add_response('get_bucket_acl', {'Grants': []}, {'Bucket': 'data'})
    s3.add_response('get_bucket_policy', {'Policy': json.dumps(DELEGATING)}, {'Bucket': 'data'})
    s3.add_response('get_bucket_location', {'LocationConstraint': 'eu-west-1'}, {'Bucket': 'data'})   # once
    _stub_cloudfront(aws)
    with aws:
        result, = _quietly(lambda: PublicExposureService()._check_s3_public(aws.session, aws.region))
    assert result['Region'] == 'eu-west-1'


def test_public_exposure_public_bucket_policy_needs_no_access_point():
    """A bucket public by its own policy is reported as before, no access point read."""
    policy = {'Statement': [{'Effect': 'Allow', 'Principal': '*', 'Action': 's3:GetObject',
                             'Resource': 'arn:aws:s3:::data/*'}]}
    (result,), errors, _ = _exposure_s3(policy=policy, expect_points=False, reported=True)
    assert errors == [] and result['Protections'] == ['Account PublicAccessBlock ✗']


SHARED = {'Version': '2012-10-17', 'Statement': [DELEGATING['Statement'][0], {
    'Effect': 'Allow', 'Principal': {'AWS': 'arn:aws:iam::999999999999:root'}, 'Action': 's3:GetObject',
    'Resource': 'arn:aws:s3:::data/*'}]}     # delegating, and shared with another account


def _bedrock010(points, location=None, bucket_pab=None, policy=DELEGATING, location_error=None, with_errors=False,
                **ap):
    from kosty.providers.aws.services.bedrock import _usage
    from kosty.providers.aws.services.bedrock.check_cross_account_model_access import check_cross_account_model_access
    aws = StubbedAWS()
    br = aws.stub('bedrock')
    br.add_response('list_custom_models', {'modelSummaries': [{
        'modelArn': f'arn:aws:bedrock:us-east-1:{ACCOUNT_ID}:custom-model/m', 'modelName': 'm',
        'creationTime': '2025-01-01T00:00:00Z', 'baseModelArn': 'arn:aws:bedrock:us-east-1::foundation-model/x',
        'baseModelName': 'x'}]})
    br.add_response('get_custom_model', {'modelArn': f'arn:aws:bedrock:us-east-1:{ACCOUNT_ID}:custom-model/m',
                                         'modelName': 'm', 'jobArn': f'arn:aws:bedrock:us-east-1:{ACCOUNT_ID}:job/j',
                                         'baseModelArn': 'arn:aws:bedrock:us-east-1::foundation-model/x',
                                         'trainingDataConfig': {'s3Uri': 's3://data/train/'},
                                         'outputDataConfig': {'s3Uri': 's3://out/'},
                                         'creationTime': '2025-01-01T00:00:00Z'}, {'modelIdentifier': 'm'})
    s3 = aws.stub('s3')
    s3.add_response('get_bucket_policy', {'Policy': json.dumps(policy)}, {'Bucket': 'data'})
    ctl = aws.stub('s3control')
    ctl.add_client_error('get_public_access_block', 'NoSuchPublicAccessBlockConfiguration',
                         expected_params={'AccountId': ACCOUNT_ID})
    if location_error:
        s3.add_client_error('get_public_access_block', 'NoSuchPublicAccessBlockConfiguration',
                            expected_params={'Bucket': 'data'})
        s3.add_client_error('get_bucket_location', location_error, expected_params={'Bucket': 'data'})
    elif bucket_pab:
        s3.add_response('get_public_access_block', {'PublicAccessBlockConfiguration': bucket_pab}, {'Bucket': 'data'})
    else:
        s3.add_client_error('get_public_access_block', 'NoSuchPublicAccessBlockConfiguration',
                            expected_params={'Bucket': 'data'})
        s3.add_response('get_bucket_location', {'LocationConstraint': location} if location else {},
                        {'Bucket': 'data'})   # none: us-east-1
        _access_points(aws.stub_regional('s3control', location) if location else ctl, points, **ap)
    with aws, patch.object(_usage, 'bedrock_used', return_value=True):
        run = (lambda: check_cross_account_model_access(session=aws.session, region=aws.region))
        return _with_errors(run) if with_errors else _quietly(run)


def test_bedrock_010_training_bucket_behind_a_public_access_point():
    """bedrock-010 says "public" as s3-009 does (3.13.1 notes: S3 "public" is the same in
    s3-009, public exposure and bedrock-010): the delegating bucket was not reported."""
    finding, = _bedrock010([('open-ap', 'Internet')])        # observed (3.13.1): []
    assert finding.issue == 'Training data bucket: access point(s) with a public policy: open-ap'
    assert finding.resource_id == 'data' and finding.severity.value == 'high'
    assert _bedrock010([('closed', 'Internet')], statuses={'closed': False}) == []
    # the access points of a bucket in another region are read there
    assert len(_bedrock010([('open-ap', 'Internet')], location='eu-west-1')) == 1
    # the bucket's Block Public Access covers its access points (none is listed)
    assert _bedrock010([], bucket_pab=dict(OPEN_PAB, RestrictPublicBuckets=True)) == []


SHARED_ISSUE = 'Training data bucket shared with account(s) 999999999999'


def test_bedrock_010_shared_and_delegating_bucket_keeps_the_external_account_finding():
    """Review (lot 144): no public access point: the grant to another account is still reported."""
    assert [f.issue for f in _bedrock010([('vpc-ap', 'VPC')], policy=SHARED)] == [SHARED_ISSUE]


@pytest.mark.parametrize('kw, code', [({'list_error': 'AccessDenied'}, 'AccessDenied'),
                                      ({'list_error': 'SlowDown'}, 'SlowDown'),
                                      ({'location_error': 'AccessDenied'}, 'AccessDenied')])
def test_bedrock_010_access_points_unreadable_keeps_the_external_account_finding(kw, code):
    """Review (lot 144): ListAccessPoints / GetBucketLocation failing skipped the statements:
    the external-account finding of 1cbab96 was lost. The error is recorded, the statements read."""
    findings, errors = _bedrock010([], policy=SHARED, with_errors=True, **kw)
    assert [f.issue for f in findings] == [SHARED_ISSUE]          # observed (lot 144 v1): []
    assert any(code in e for e in errors)


def test_bedrock_010_public_access_point_is_the_one_finding_of_the_bucket():
    """One finding per bucket (as for a wildcard statement): the public access point, the
    most open grant, not also the external account."""
    findings = _bedrock010([('open-ap', 'Internet')], policy=SHARED)
    assert [f.issue for f in findings] == ['Training data bucket: access point(s) with a public policy: open-ap']


def test_s3_009_public_exposure_and_bedrock_010_agree():
    """One scenario, three checks: the same access point makes the bucket public."""
    from kosty.providers.aws.services.s3.check_wildcard_policy import check_wildcard_policy
    aws = StubbedAWS()
    ctl = aws.stub('s3control')
    ctl.add_client_error('get_public_access_block', 'NoSuchPublicAccessBlockConfiguration',
                         expected_params={'AccountId': ACCOUNT_ID})
    s3 = aws.stub('s3')
    s3.add_response('list_buckets', {'Buckets': [{'Name': 'data', 'BucketRegion': 'us-east-1'}]})
    s3.add_response('get_bucket_policy', {'Policy': json.dumps(DELEGATING)}, {'Bucket': 'data'})
    s3.add_client_error('get_public_access_block', 'NoSuchPublicAccessBlockConfiguration',
                        expected_params={'Bucket': 'data'})
    _access_points(ctl, [('open-ap', 'Internet')])
    with aws:
        s3_009 = _quietly(lambda: check_wildcard_policy(session=aws.session, region=aws.region))
    exposure, errors, _ = _exposure_s3(reported=True)
    assert errors == []
    assert [f.resource_id for f in s3_009] == [r['ResourceId'] for r in exposure] == \
        [f.resource_id for f in _bedrock010([('open-ap', 'Internet')])] == ['data']


# ==========================================================================
# 2. Internet coverage over every rule of a group and every group of an interface
# ==========================================================================
def _rule(port, *cidrs, protocol='tcp', to_port=None):
    rule = {'IpProtocol': protocol, 'IpRanges': [{'CidrIp': c} for c in cidrs if ':' not in c],
            'Ipv6Ranges': [{'CidrIpv6': c} for c in cidrs if ':' in c]}
    if protocol != '-1':
        rule.update(FromPort=port, ToPort=port if to_port is None else to_port)
    return rule


LOW, HIGH = '0.0.0.0/1', '128.0.0.0/1'
LOW6, HIGH6 = '::/1', '8000::/1'


def _group(group_id, *rules):
    return {'GroupId': group_id, 'GroupName': group_id, 'Description': group_id, 'OwnerId': ACCOUNT_ID,
            'VpcId': 'vpc-1', 'IpPermissions': list(rules)}


# test_sg_union.py: 22 in one rule, 0-65535 in another, one half each
TWO_RULES = _group('sg-two', _rule(22, LOW), _rule(0, HIGH, to_port=65535))


def test_world_open_runs_and_ports():
    from kosty.providers.aws.sg_utils import WORLD_IPV4, WORLD_IPV6, world_open_port_sources, world_open_runs
    rules = TWO_RULES['IpPermissions']
    assert world_open_runs(rules, 'tcp', WORLD_IPV4) == [(22, 22)]
    assert world_open_runs(rules, 'udp', WORLD_IPV4) == []
    assert world_open_port_sources(rules, (22, 23, 3389)) == {22: [WORLD_IPV4]}
    # halves on DIFFERENT ports open neither port
    assert world_open_port_sources([_rule(22, LOW), _rule(3389, HIGH)], (22, 3389)) == {}
    # one half on 20-25, the other on 22-30: 22-25 only (exact intersection)
    assert world_open_runs([_rule(20, LOW, to_port=25), _rule(22, HIGH, to_port=30)], 'tcp', WORLD_IPV4) == [(22, 25)]
    # adjacent elementary intervals merge into one run
    assert world_open_runs([_rule(0, LOW, to_port=65535), _rule(20, HIGH, to_port=21), _rule(22, HIGH, to_port=30)],
                           'tcp', WORLD_IPV4) == [(20, 30)]
    # TCP half + UDP half: neither protocol open; an all-traffic half counts for both
    assert world_open_port_sources([_rule(22, LOW), _rule(22, HIGH, protocol='udp')], (22,), tcp_only=False) == {}
    assert world_open_port_sources([_rule(22, LOW, protocol='udp'), _rule(0, HIGH, protocol='-1')], (22,),
                                   tcp_only=False) == {22: [WORLD_IPV4]}
    assert world_open_port_sources([_rule(22, LOW, protocol='udp'), _rule(0, HIGH, protocol='-1')], (22,)) == {}
    assert world_open_port_sources([_rule(22, LOW, protocol='17'), _rule(22, HIGH, protocol='6')], (22,),
                                   tcp_only=False) == {}
    assert world_open_port_sources([_rule(53, LOW, protocol='17'), _rule(53, HIGH, protocol='udp')], (53,),
                                   tcp_only=False) == {53: [WORLD_IPV4]}       # protocol numbers
    # open in TCP and UDP: the source is named once
    assert world_open_port_sources([_rule(0, LOW, protocol='-1'), _rule(0, HIGH, protocol='-1')], (53,),
                                   tcp_only=False) == {53: [WORLD_IPV4]}
    # IPv6 halves, and both families
    assert world_open_port_sources([_rule(22, LOW6), _rule(22, HIGH6)], (22,)) == {22: [WORLD_IPV6]}
    assert world_open_port_sources([_rule(22, LOW, LOW6), _rule(22, HIGH, HIGH6)], (22,)) == \
        {22: [WORLD_IPV4, WORLD_IPV6]}
    # protocol number 6 is TCP: it completes a "tcp" half
    assert world_open_port_sources([_rule(22, LOW, protocol='6'), _rule(22, HIGH)], (22,)) == {22: [WORLD_IPV4]}
    # one family's halves never complete the other's
    assert world_open_port_sources([_rule(22, LOW), _rule(22, HIGH6)], (22,)) == {}
    # a range rule whose halves meet on part of it only
    assert world_open_port_sources([_rule(20, LOW, to_port=21), _rule(21, HIGH, to_port=22)], (20, 21, 22)) == \
        {21: [WORLD_IPV4]}
    # ICMP rules open no port
    assert world_open_runs([_rule(-1, LOW, protocol='icmp'), _rule(-1, HIGH, protocol='icmp')], 'tcp', WORLD_IPV4) == []


def test_world_open_ranges_adds_ports_only_rules_together_open():
    from kosty.providers.aws.sg_utils import WORLD_IPV4, WORLD_IPV6, format_ranges, world_open_ranges
    assert world_open_ranges(TWO_RULES['IpPermissions']) == [(22, 22)]
    # a rule open alone keeps its range; overlapping union ports are not listed twice
    rules = [_rule(22, '0.0.0.0/0'), _rule(23, '0.0.0.0/0'), _rule(0, LOW, to_port=65535), _rule(80, HIGH)]
    assert world_open_ranges(rules) == [(22, 22), (23, 23), (80, 80)]
    assert format_ranges(world_open_ranges([_rule(20, '0.0.0.0/0', to_port=25), _rule(0, LOW, to_port=65535),
                                            _rule(22, HIGH, to_port=30)])) == '20-25, 26-30'
    # TCP and UDP runs of the same ports are listed once
    assert world_open_ranges([_rule(53, LOW, protocol='-1'), _rule(53, HIGH, protocol='-1')]) == [(0, 65535)]
    assert world_open_ranges([_rule(53, LOW, protocol='udp'), _rule(53, HIGH, protocol='udp')]) == [(53, 53)]
    # families: IPv6 halves on an IPv4-only interface open nothing
    six = [_rule(22, LOW6), _rule(22, HIGH6)]
    assert world_open_ranges(six, {WORLD_IPV4}) == [] and world_open_ranges(six, {WORLD_IPV6}) == [(22, 22)]
    assert world_open_ranges([_rule(22, LOW), _rule(22, HIGH)], {WORLD_IPV6}) == []


def _sg_check(check, *groups):
    aws = StubbedAWS()
    aws.stub('ec2').add_response('describe_security_groups', {'SecurityGroups': list(groups)})
    with aws:
        return _quietly(lambda: check(session=aws.session, region=aws.region))


def test_sg_001_two_rules_of_one_group():
    """Bug (audit 35): port 22 open through 0.0.0.0/1 + 128.0.0.0/1 was not reported."""
    from kosty.providers.aws.services.sg.check_security_groups import check_ssh_rdp_open
    finding, = _sg_check(check_ssh_rdp_open, TWO_RULES)                     # observed (3.13.1): []
    assert finding.resource_id == 'sg-two'
    assert finding.issue == 'Port 22 open to 0.0.0.0/0 (several rules together)'
    both = _group('sg-b', _rule(22, LOW, LOW6), _rule(3389, LOW, LOW6), _rule(0, HIGH, HIGH6, protocol='-1'))
    assert [f.issue for f in _sg_check(check_ssh_rdp_open, both)] == \
        ['Port 22/3389 open to 0.0.0.0/0 and ::/0 (several rules together)']
    # halves on different ports, halves in different groups: no group is open
    assert _sg_check(check_ssh_rdp_open, _group('sg-x', _rule(22, LOW), _rule(3389, HIGH))) == []
    assert _sg_check(check_ssh_rdp_open, _group('sg-a', _rule(22, LOW)), _group('sg-c', _rule(22, HIGH))) == []
    # a rule open by itself: the finding is unchanged (one rule, its own sources)
    assert [f.issue for f in _sg_check(check_ssh_rdp_open, _group('sg-o', _rule(22, '0.0.0.0/0'), _rule(3389, LOW)))] \
        == ['Port 22 open to 0.0.0.0/0']


def test_sg_002_all_ports_through_two_rules():
    from kosty.providers.aws.services.sg.check_security_groups import check_all_ports_open
    groups = [_group('sg-all', _rule(0, LOW, protocol='-1'), _rule(0, HIGH, protocol='-1')),
              _group('sg-udp', _rule(0, LOW, protocol='udp', to_port=65535), _rule(0, HIGH, protocol='udp', to_port=65535)),
              _group('sg-6', _rule(0, LOW6, protocol='-1'), _rule(0, HIGH6, protocol='-1')),
              _group('sg-part', _rule(0, LOW, to_port=65535), _rule(1, HIGH, to_port=65534)),   # 65535 not open
              _group('sg-mixed', _rule(0, LOW, to_port=65535), _rule(0, HIGH, protocol='udp', to_port=65535)),
              _group('sg-one', _rule(0, '0.0.0.0/0', protocol='-1'))]
    assert [(f.resource_id, f.issue) for f in _sg_check(check_all_ports_open, *groups)] == [
        ('sg-all', 'All traffic open to 0.0.0.0/0 (several rules together)'),   # lot 187: was 'All tcp ports'
        ('sg-udp', 'All udp ports open to 0.0.0.0/0 (several rules together)'),
        ('sg-6', 'All traffic open to ::/0 (several rules together)'),
        ('sg-one', 'All traffic open to 0.0.0.0/0')]
    # port 0 is not needed (rule_is_all_ports starts at 1, as before)
    assert len(_sg_check(check_all_ports_open, _group('sg-1', _rule(1, LOW, to_port=65535),
                                                      _rule(1, HIGH, to_port=65535)))) == 1


def test_sg_004_database_port_through_two_rules():
    from kosty.providers.aws.services.sg.check_sg_advanced import check_database_ports_open
    group = _group('sg-db', _rule(5432, LOW), _rule(5000, HIGH, to_port=6000), _rule(3306, LOW))
    finding, = _sg_check(check_database_ports_open, group)
    assert finding.issue == 'Database ports open to 0.0.0.0/0 (several rules together) (ports 5432)'
    assert _sg_check(check_database_ports_open, _group('sg-x', _rule(5432, LOW), _rule(3306, HIGH))) == []


# --- instance level: every group of the public interface --------------------------------------
def _instance(*interfaces, instance_groups=('sg-a', 'sg-b')):
    """interfaces: (group ids, public?, ipv6?) per interface."""
    enis = []
    for index, (groups, public, ipv6) in enumerate(interfaces):
        eni = {'NetworkInterfaceId': f'eni-{index}', 'Attachment': {'DeviceIndex': index},
               'PrivateIpAddress': f'10.0.{index}.5', 'Groups': [{'GroupId': g, 'GroupName': g} for g in groups]}
        if public:
            eni['Association'] = {'PublicIp': f'203.0.113.{10 + index}', 'IpOwnerId': ACCOUNT_ID}
        if ipv6:
            eni['Ipv6Addresses'] = [{'Ipv6Address': f'2600:1f18::{index + 1}'}]
        enis.append(eni)
    return {'InstanceId': 'i-0123456789abcdef0', 'InstanceType': 't3.micro', 'State': {'Name': 'running'},
            'SecurityGroups': [{'GroupId': g, 'GroupName': g} for g in instance_groups],
            'MetadataOptions': {'HttpTokens': 'required', 'HttpEndpoint': 'enabled'}, 'NetworkInterfaces': enis}


# test_sg_union2.py: the two halves in two groups of the same interface
HALF_A = _group('sg-a', _rule(22, LOW))
HALF_B = _group('sg-b', _rule(22, HIGH))


def _ec2_open(check, inst, *groups, instances_read=True):
    aws = StubbedAWS()
    ec2 = aws.stub('ec2')
    ec2.add_response('describe_security_groups', {'SecurityGroups': list(groups)})
    if instances_read:
        ec2.add_response('describe_instances', {'Reservations': [{'Instances': [inst]}]})
    with aws:
        return _quietly(lambda: check(session=aws.session, region=aws.region))


def test_ec2_005_halves_in_two_groups_of_the_public_interface():
    """Bug (audit 35): coverage was computed per rule: 0.0.0.0/1 in one group and
    128.0.0.0/1 in another, both on the public interface, was not "open"."""
    from kosty.providers.aws.services.ec2.check_open_ports import check_ssh_open
    inst = _instance((('sg-a', 'sg-b'), True, False))
    assert [f.issue for f in _ec2_open(check_ssh_open, inst, HALF_A, HALF_B)] == \
        ['SSH port 22 open to 0.0.0.0/0']                                    # observed (3.13.1): []
    # two rules of one group too (test_sg_union.py)
    assert len(_ec2_open(check_ssh_open, _instance((('sg-two',), True, False)), TWO_RULES)) == 1


def test_ec2_005_halves_not_on_the_same_public_interface():
    from kosty.providers.aws.services.ec2.check_open_ports import check_ssh_open
    # sg-b sits on the private eth1 only: the public eth0 has one half
    inst = _instance((('sg-a',), True, False), (('sg-b',), False, False))
    assert _ec2_open(check_ssh_open, inst, HALF_A, HALF_B) == []
    # each interface public, one half each: no address is reachable from everywhere
    inst = _instance((('sg-a',), True, False), (('sg-b',), True, False))
    assert _ec2_open(check_ssh_open, inst, HALF_A, HALF_B) == []
    # halves on different ports
    inst = _instance((('sg-a', 'sg-r'), True, False))
    assert _ec2_open(check_ssh_open, inst, HALF_A, _group('sg-r', _rule(3389, HIGH)), instances_read=False) == []


def test_ec2_005_no_instance_listed_when_no_rules_together_are_open():
    """Every rule of the region together opening nothing, no interface can: the instances
    are not listed (as before, when no group was open)."""
    from kosty.providers.aws.services.ec2.check_open_ports import check_ssh_open
    assert _ec2_open(check_ssh_open, None, HALF_A, _group('sg-r', _rule(22, '10.0.0.0/8')),
                     instances_read=False) == []


def test_ec2_005_ipv6_halves_follow_the_interfaces_family():
    from kosty.providers.aws.services.ec2.check_open_ports import check_ssh_open
    six_a, six_b = _group('sg-a', _rule(22, LOW6)), _group('sg-b', _rule(22, HIGH6))
    inst = _instance((('sg-a', 'sg-b'), False, True))
    assert [f.issue for f in _ec2_open(check_ssh_open, inst, six_a, six_b)] == ['SSH port 22 open to ::/0']
    inst = _instance((('sg-a', 'sg-b'), True, False))                       # IPv4 only
    assert _ec2_open(check_ssh_open, inst, six_a, six_b) == []


def test_ec2_006_and_007_use_the_same_union():
    from kosty.providers.aws.services.ec2.check_open_ports import check_database_ports_open, check_rdp_open
    inst = _instance((('sg-a', 'sg-b'), True, False))
    rdp = (_group('sg-a', _rule(3389, LOW)), _group('sg-b', _rule(3000, HIGH, to_port=4000)))
    assert [f.issue for f in _ec2_open(check_rdp_open, inst, *rdp)] == ['RDP port 3389 open to 0.0.0.0/0']
    db = (_group('sg-a', _rule(5432, LOW)), _group('sg-b', _rule(0, HIGH, protocol='-1')))
    assert [f.issue for f in _ec2_open(check_database_ports_open, inst, *db)] == \
        ['Database ports open to 0.0.0.0/0']


def _exposure_ec2(inst, *groups):
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    aws = StubbedAWS()
    ec2 = aws.stub('ec2')
    ec2.add_response('describe_instances', {'Reservations': [{'Instances': [inst]}]})
    ec2.add_response('describe_security_groups', {'SecurityGroups': list(groups)},
                     {'GroupIds': sorted(g['GroupId'] for g in groups)})
    with aws:
        return _quietly(lambda: PublicExposureService()._check_ec2_public_ips(aws.session, aws.region))


def test_public_exposure_ec2_halves_in_two_groups():
    """Bug (audit 35): the instance was "Partially Protected" with no open SG port."""
    result, = _exposure_ec2(_instance((('sg-a', 'sg-b'), True, False)), HALF_A, HALF_B)
    assert 'SG open ports: 22 ✗' in result['Protections']                  # observed: absent
    # lot 179: a public /1 (an sg-005 "wide CIDR") counts as the internet for the rating, on
    # every port it opens: 128.0.0.0/1 on 0-65535 opens all ports (was "22")
    result, = _exposure_ec2(_instance((('sg-two',), True, False), instance_groups=('sg-two',)), TWO_RULES)
    assert 'SG open ports: all (wide public CIDR 128.0.0.0/1) ✗' in result['Protections']
    # not on the same public interface: the halves do not add up; each half is wide (lot 179)
    result, = _exposure_ec2(_instance((('sg-a',), True, False), (('sg-b',), False, False)), HALF_A)
    assert 'SG open ports: 22 (wide public CIDR 0.0.0.0/1) ✗' in result['Protections']
    # halves on web ports only stay "web-only"
    web = (_group('sg-a', _rule(443, LOW)), _group('sg-b', _rule(443, HIGH)))
    result, = _exposure_ec2(_instance((('sg-a', 'sg-b'), True, False)), *web)
    assert 'SG web-only ✓' in result['Protections']


def test_public_exposure_ec2_open_ports_computed_once_per_interface_groups():
    """Review (lot 144): 500 instances sharing a 1000-rule group took ~110 s: the open
    ports of one set of groups (and address families) are computed once per scan."""
    from kosty.providers.aws.services.public_exposure import service as mod
    instances = [dict(_instance((('sg-a', 'sg-b'), True, False)), InstanceId=f'i-{n:017x}') for n in range(40)]
    instances.append(dict(_instance((('sg-a',), True, False)), InstanceId='i-other'))           # other groups
    instances.append(dict(_instance((('sg-a', 'sg-b'), False, True)), InstanceId='i-ipv6'))     # other family
    aws = StubbedAWS()
    ec2 = aws.stub('ec2')
    ec2.add_response('describe_instances', {'Reservations': [{'Instances': instances}]})
    ec2.add_response('describe_security_groups', {'SecurityGroups': [HALF_A, HALF_B]}, {'GroupIds': ['sg-a', 'sg-b']})
    with aws, patch.object(mod, 'world_open_ranges', wraps=mod.world_open_ranges) as computed:
        results = _quietly(lambda: mod.PublicExposureService()._check_ec2_public_ips(aws.session, aws.region))
    assert computed.call_count == 3
    rated = {r['ResourceId']: r['Protections'] for r in results}
    assert all('SG open ports: 22 ✗' in rated[f'i-{n:017x}'] for n in range(40))
    # i-other: half the IPv4 internet, a wide CIDR, rated open (lot 179); i-ipv6: IPv4 rules only
    assert 'SG open ports: 22 (wide public CIDR 0.0.0.0/1) ✗' in rated['i-other']
    assert not any(p.startswith('SG open ports') for p in rated['i-ipv6'])


def test_ec2_005_open_ports_computed_once_per_interface_groups():
    from kosty.providers.aws.services.ec2 import check_open_ports as mod
    instances = [dict(_instance((('sg-a', 'sg-b'), True, False)), InstanceId=f'i-{n:017x}') for n in range(40)]
    instances.append(dict(_instance((('sg-a',), True, False)), InstanceId='i-other'))
    aws = StubbedAWS()
    ec2 = aws.stub('ec2')
    ec2.add_response('describe_security_groups', {'SecurityGroups': [HALF_A, HALF_B]})
    ec2.add_response('describe_instances', {'Reservations': [{'Instances': instances}]})
    with aws, patch.object(mod, 'world_open_port_sources', wraps=mod.world_open_port_sources) as computed:
        findings = _quietly(lambda: mod.check_ssh_open(session=aws.session, region=aws.region))
    assert computed.call_count == 3        # the region-wide pre-check + two sets of groups
    assert len(findings) == 40 and 'i-other' not in [f.resource_id for f in findings]


def test_public_exposure_rds_group_with_two_halves():
    """Groups rated one by one (RDS, EKS ...) see the halves of one group too."""
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    # lot 179: each half is a wide public CIDR (sg-005), open for the rating on its own ports
    assert PublicExposureService._sg_protection('sg-two', TWO_RULES) == \
        'SG sg-two open to internet and wide public CIDR 128.0.0.0/1 (ports all) ✗'
    assert PublicExposureService._sg_protection('sg-a', HALF_A) == \
        'SG sg-a open to wide public CIDR 0.0.0.0/1 (ports 22) ✗'


def test_eip_003_halves_in_two_groups():
    from kosty.providers.aws.services.eip.check_eips_advanced import check_eips_with_dangerous_sg
    inst = _instance((('sg-a', 'sg-b'), True, False))

    def run(*groups):
        aws = StubbedAWS()
        ec2 = aws.stub('ec2')
        ec2.add_response('describe_addresses', {'Addresses': [
            {'PublicIp': '203.0.113.10', 'AllocationId': 'eipalloc-1', 'InstanceId': inst['InstanceId'],
             'NetworkInterfaceId': 'eni-0', 'Domain': 'vpc'}]})
        ec2.add_response('describe_instances', {'Reservations': [{'Instances': [inst]}]},
                         {'InstanceIds': [inst['InstanceId']]})
        ec2.add_response('describe_security_groups', {'SecurityGroups': list(groups)},
                         {'GroupIds': ['sg-a', 'sg-b']})
        with aws:
            return [f.issue for f in _quietly(lambda: check_eips_with_dangerous_sg(session=aws.session,
                                                                                  region=aws.region))]
    assert run(HALF_A, HALF_B) == ['EIP 203.0.113.10 on instance with port 22 open to internet']
    assert run(_group('sg-a', _rule(22, LOW6)), _group('sg-b', _rule(22, HIGH6))) == []   # IPv4 address
    assert run(_group('sg-a', _rule(22, LOW), _rule(3389, '0.0.0.0/0')), HALF_B) == \
        ['EIP 203.0.113.10 on instance with port 22/3389 open to internet']


# ==========================================================================
# 3. iam-012: an Allow on aud only, pinned by a "Deny unless" on the subject
# ==========================================================================
GITHUB = 'token.actions.githubusercontent.com'
GH_ARN = f'arn:aws:iam::{ACCOUNT_ID}:oidc-provider/{GITHUB}'
GH_AUD = {'StringEquals': {f'{GITHUB}:aud': 'sts.amazonaws.com'}}
ALLOW_AUD = {'Effect': 'Allow', 'Principal': {'Federated': GH_ARN}, 'Action': 'sts:AssumeRoleWithWebIdentity',
             'Condition': GH_AUD}


def _deny(condition, principal=None, action='sts:AssumeRoleWithWebIdentity', field='Action'):
    return {'Effect': 'Deny', 'Principal': {'Federated': GH_ARN} if principal is None else principal,
            field: action, 'Condition': condition}


def _iam012(*statements):
    from datetime import datetime, timezone
    from kosty.providers.aws.services.iam.check_cross_account_no_external_id import \
        check_cross_account_no_external_id
    role = {'Path': '/', 'RoleName': 'r', 'RoleId': 'AROAXXXXXXXXXXXXXXXX', 'Arn': f'arn:aws:iam::{ACCOUNT_ID}:role/r',
            'CreateDate': datetime(2025, 1, 1, tzinfo=timezone.utc),
            'AssumeRolePolicyDocument': json.dumps({'Version': '2012-10-17', 'Statement': list(statements)})}
    aws = StubbedAWS()
    aws.stub('iam').add_response('list_roles', {'Roles': [role], 'IsTruncated': False})
    with aws:
        findings = _quietly(lambda: check_cross_account_no_external_id(session=aws.session, region=aws.region))
    return [f.severity.value for f in findings]


SUB = f'{GITHUB}:sub'


@pytest.mark.parametrize('deny', [
    _deny({'StringNotLike': {SUB: 'repo:octo-org/*'}}),                           # audit 35's case
    _deny({'StringNotEquals': {SUB: ['repo:octo-org/app:ref:refs/heads/main',
                                     'repo:octo-org/app:environment:prod']}}),
    _deny({'StringNotLikeIfExists': {SUB: 'repo:octo-org/*'}}),                   # also denies no sub
    _deny({'StringNotEqualsIgnoreCase': {SUB: 'Repo:octo-org/app:ref:refs/heads/main'}}),   # Repo: = repo:
    _deny({'StringNotEquals': {f'{GITHUB}:repository_owner_id': '123456'}}),      # another pinning claim
    _deny({'StringNotLike': {SUB: 'repo:octo-org/*'}}, principal='*'),            # every principal
    _deny({'StringNotLike': {SUB: 'repo:octo-org/*'}}, principal={'Federated': ['x', GH_ARN]}),
    _deny({'StringNotLike': {SUB: 'repo:octo-org/*'}}, action=['sts:TagSession', 'sts:AssumeRole*']),
    _deny({'StringNotLike': {SUB: 'repo:octo-org/*'}}, action='sts:AssumeRole', field='NotAction'),
    _deny({'StringNotLike': {f'{GITHUB}/:sub': 'repo:octo-org/*'}}),              # issuer/:sub = issuer:sub
])
def test_iam_012_deny_unless_pinned_subject_pins_the_role(deny):
    """Bug (audit 35): only Allow statements were read: Allow aud + Deny unless sub
    repo:octo-org/* lets only octo-org's repositories in, yet it was CRITICAL."""
    assert _iam012(ALLOW_AUD, deny) == []                                     # observed: ['critical']
    assert _iam012(deny, ALLOW_AUD) == []                                     # order does not matter


@pytest.mark.parametrize('deny', [
    _deny({'StringNotLike': {SUB: 'repo:*'}}),                                    # pins no owner
    _deny({'StringNotEquals': {SUB: 'Repo:octo-org/app:ref:refs/heads/main'}}),   # case-sensitive: no claim
    _deny({'StringNotLike': {SUB: ['repo:octo-org/*', 'repo:*']}}),               # one value pins nothing
    _deny({'StringNotEquals': {SUB: 'environment:production'}}),                  # any org's environment
    _deny({'StringNotLike': {SUB: 'repo:octo-org/*', f'{GITHUB}:aud': 'sts.amazonaws.com'}}),   # keys ANDed
    _deny({'StringNotLike': {SUB: 'repo:octo-org/*'}, 'Bool': {'aws:SecureTransport': 'false'}}),
    _deny({'ForAnyValue:StringNotLike': {SUB: 'repo:octo-org/*'}}),
    _deny({'ForAllValues:StringNotLike': {SUB: 'repo:octo-org/*'}}),
    _deny({'StringLike': {SUB: 'repo:evil/*'}}),                                  # a positive Deny
    _deny({'StringNotEquals': {f'{GITHUB}:aud': 'sts.amazonaws.com'}}),           # aud pins no owner
    _deny({'StringNotLike': {SUB: 'repo:octo-org/*'}},
          principal={'Federated': f'arn:aws:iam::{ACCOUNT_ID}:oidc-provider/gitlab.com'}),   # another provider
    _deny({'StringNotLike': {SUB: 'repo:octo-org/*'}}, principal={'AWS': '*'}),   # not read (conservative)
    _deny({'StringNotLike': {SUB: 'repo:octo-org/*'}}, action='sts:TagSession'),
    _deny({'StringNotLike': {SUB: 'repo:octo-org/*'}}, action='sts:AssumeRoleWithWebIdentity', field='NotAction'),
    _deny({'StringNotLike': {SUB: 'repo:octo-org/*'}}, action='sts:AssumeRoleWith*', field='NotAction'),
    _deny({}),
    dict(_deny({'StringNotLike': {SUB: 'repo:octo-org/*'}}), Effect='Allow'),     # an Allow is no Deny
])
def test_iam_012_deny_that_does_not_pin_keeps_the_finding(deny):
    assert _iam012(ALLOW_AUD, deny) == ['critical']


def test_iam_012_deny_without_principal_or_condition_object_keeps_the_finding():
    no_principal = {k: v for k, v in _deny({'StringNotLike': {SUB: 'repo:octo-org/*'}}).items() if k != 'Principal'}
    not_principal = dict(no_principal, NotPrincipal={'Federated': 'x'})
    for deny in (no_principal, not_principal, dict(_deny({}), Condition=['x']),
                 _deny({'StringNotLike': ['x']}), _deny({'StringNotLike': {SUB: 'repo:octo-org/*'}},
                                                         principal={'Federated': None})):
        assert _iam012(ALLOW_AUD, deny) == ['critical'], deny


def test_iam_012_documented_choices_unchanged():
    """IfExists / ForAllValues: on the Allow still pin nothing (documented in lot 138)."""
    for operator in ('StringLikeIfExists', 'ForAllValues:StringLike'):
        stmt = dict(ALLOW_AUD, Condition={operator: {SUB: 'repo:octo-org/*'}})
        assert _iam012(stmt) == ['critical'], operator
    assert _iam012(dict(ALLOW_AUD, Condition={'StringLike': {SUB: 'repo:octo-org/*'}})) == []
    assert _iam012(ALLOW_AUD) == ['critical']


def test_iam_012_deny_pins_per_provider():
    """A Deny naming GitHub does not pin a GitLab provider of the same Allow."""
    gitlab = f'arn:aws:iam::{ACCOUNT_ID}:oidc-provider/gitlab.com'
    allow = dict(ALLOW_AUD, Principal={'Federated': [GH_ARN, gitlab]}, Condition={})
    findings = _iam012(allow, _deny({'StringNotLike': {SUB: 'repo:octo-org/*'}}))
    assert findings == ['critical']
    deny_gitlab = _deny({'StringNotLike': {'gitlab.com:sub': 'project_path:grp/*'}}, principal={'Federated': gitlab})
    assert _iam012(allow, _deny({'StringNotLike': {SUB: 'repo:octo-org/*'}}), deny_gitlab) == []
