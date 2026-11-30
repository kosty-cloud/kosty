"""Contract test: every registered check, run against generated AWS responses.

See tests/contract.py. botocore validates every request against the real
service model and the responses follow the real output shapes, so this
catches, for all 151 checks at once and without AWS:

* calls to operations that do not exist, unknown or missing parameters,
  values that violate the model (length, type);
* response keys read but never returned, values parsed with the wrong type;
* any exception a check raises or contains while handling ordinary data.

Mode ``empty`` (every list empty) and mode ``one`` (one generated element per
list, so per-resource code paths run) are both exercised. A new check is
covered automatically. This test asserts no error, not that a finding is
built: generated data rarely meets a check's condition.
"""

import pytest

from kosty.core.engine import ScanEngine
from kosty.core.loader import PluginLoader
from kosty.core.registry import registry
from tests.contract import FakeAWS, no_sleep
from tests.conftest import _services_dir


def _check_ids():
    PluginLoader().load_directory(_services_dir())
    return sorted(c['metadata'].check_id for c in registry.get_checks_by_provider('aws'))


CHECK_IDS = _check_ids()


def _run(check_id, mode):
    if registry.get_check(check_id) is None:  # another test cleared the registry
        PluginLoader().load_directory(_services_dir())
    with no_sleep(), FakeAWS(mode) as aws:
        result = ScanEngine(max_workers=1).run_service(aws.session, ['us-east-1'], check_id=check_id, deep=True)
    return result, aws


def test_every_check_is_covered():
    assert len(CHECK_IDS) >= 151


@pytest.mark.parametrize("mode", ["empty", "one"])
@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_check_honours_the_api_contract(check_id, mode):
    result, aws = _run(check_id, mode)
    assert result.errors == [], "\n".join(result.errors)
    assert aws.calls, f"{check_id} made no AWS call"


def test_generated_data_reaches_the_finding_code():
    """Guard: with one element per list, a majority of checks must produce a
    finding, otherwise the generator stopped exercising per-resource code."""
    producing = sum(1 for cid in CHECK_IDS if _run(cid, "one")[0].findings)
    assert producing >= 55  # ec2-003 skips the generated a1.medium (smallest size)
