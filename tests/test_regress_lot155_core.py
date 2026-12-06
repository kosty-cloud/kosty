"""Regression tests of lot 155 (review of lot 154): a save_to S3 bucket name with a character
no bucket name can have (a format character inside it, a space, a colon, non-ASCII) failed
the save location check after the credentials (exit 1, 3 when they were refused) instead of
being refused before them (exit 2 for --save-to, 1 in kosty.yaml).

S3 bucket names are ASCII letters, digits, '.' and '-'; legacy us-east-1 buckets may also
have '_' and upper case ("Bucket naming rules", Amazon S3 User Guide)."""
import pytest

from kosty.core.config import save_to_problem
from tests.test_regress_lot140_core import cli  # noqa: F401 (fixture)
from tests.test_regress_lot154_core import credentials_asked  # noqa: F401 (fixture)


@pytest.mark.parametrize('value', ['s3://b؀kt/x', 's3://b​kt/', 's3://my bucket/x', 's3://bkt:1/x',
                                   's3://bkt\\x/', 's3://bé/x', 's3://bkt?x/', 's3://bkt#/', 's3://*/x',
                                   's3://bkt❤/x', 's3://' + 'a' * 256 + '/x', 's3://arn:aws:s3:us-east-1:1:accesspoint:ap/',
                                   's3://arn:aws:iam::123456789012:role/x'])
def test_impossible_bucket_name_is_refused(value):
    assert 'has a bucket name S3 cannot have' in save_to_problem(value)


@pytest.mark.parametrize('value', ['s3://bkt', 's3://bkt/', 's3://my-bkt.v2/a/', 's3://123bucket/x',
                                   's3://Legacy_Bucket/x', 's3://ab', 's3://bkt//a/', 's3://bkt/؀٢/',
                                   's3://bkt/❤️/', 's3://ap-alias-s3alias/x', 's3://name--usw2-az1--x-s3/x',
                                   's3://arn:aws:s3:us-east-1:123456789012:accesspoint:myap/reports/',
                                   's3://arn:aws:s3-outposts:us-west-2:123456789012:outpost:op-01ac5d28a6a232904'
                                   ':accesspoint:ap/r/',
                                   's3://arn:aws:s3-object-lambda:us-east-1:123456789012:accesspoint:olap/',
                                   's3://arn:aws:s3::123456789012:accesspoint:mfzwi23gnjvgw.mrap/x',
                                   's3://' + 'a' * 255 + '/x'])
def test_valid_bucket_names_still_accepted(value):
    """Legacy names (upper case, '_'), access point aliases, directory buckets and access point
    ARNs (review of lot 155: `s3://arn:aws:s3:...:accesspoint:myap/reports/` uploads to the
    access point today) are not refused: only what botocore refuses as a Bucket."""
    assert save_to_problem(value) == ''


def test_message_names_what_a_bucket_may_be():
    assert "ASCII letters, digits, '.', '-' or '_', or an access point ARN" in save_to_problem('s3://a b/x')


def test_impossible_bucket_exits_2_and_1_before_credentials(cli, credentials_asked):
    result = cli(['sqs', 'audit', '--output', 'json', '--save-to', 's3://b؀kt/x'])
    assert result.exit_code == 2 and 'bucket name S3 cannot have' in result.output, result.output
    result = cli(['sqs', 'audit'], 'default:\n  output: json\n  save_to: "s3://my bucket/x"\n')
    assert result.exit_code == 1 and 'bucket name S3 cannot have' in result.output, result.output
    assert credentials_asked == []
