"""Regression tests for lot 64 (3.13.1, 16th audit): the offline suite ignores the shell's AWS credentials."""

import os

import pytest

LEAKY = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_ROLE_ARN",
         "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_ENDPOINT_URL")


@pytest.mark.parametrize("name", LEAKY)
def test_shell_credentials_and_endpoints_are_cleared(name):
    """Bug: with keys exported in the shell, tests building a default-chain session
    called the real STS (1974 DNS lookups of sts.us-east-1.amazonaws.com)."""
    assert name not in os.environ


def test_instance_metadata_is_disabled():
    assert os.environ.get("AWS_EC2_METADATA_DISABLED") == "true"


def test_default_chain_has_no_credentials():
    import boto3
    assert boto3.Session(region_name="us-east-1").get_credentials() is None
