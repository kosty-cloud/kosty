"""Regression tests for lot 133 (3.13.1): the upgrade notes name every IAM
action added since 3.13.0, the copy of a non-git tree in tests/test_packaging.py
skips its own destination, and the multi-profile output tree lists the .sha256
sidecars."""

import importlib.util
import os
import re

import pytest

ROOT = os.path.join(os.path.dirname(__file__), '..')
_SCRIPT = os.path.join(ROOT, 'scripts', 'check_iam_policy.py')


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


@pytest.fixture(scope="module")
def policy_check():
    spec = importlib.util.spec_from_file_location("check_iam_policy_lot133", _SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --------------------------------------------------------------------------
# 1. New IAM permissions since 3.13.0
# --------------------------------------------------------------------------

# The Action list of the 3.13.0 minimum policy (`git show v3.13.0:docs/DOCUMENTATION.md`,
# "### Required Permissions"), frozen: a role built from it is what an upgrade starts from.
_POLICY_3130 = (
    'ec2:DescribeAddresses', 'ec2:DescribeFlowLogs', 'ec2:DescribeImages', 'ec2:DescribeInstances',
    'ec2:DescribeNatGateways', 'ec2:DescribeNetworkInterfaces', 'ec2:DescribeSecurityGroups',
    'ec2:DescribeSnapshots', 'ec2:DescribeSubnets', 'ec2:DescribeVolumes', 'ec2:DescribeVpcEndpoints',
    'ec2:DescribeVpcs', 'rds:Describe*', 's3:ListAllMyBuckets', 's3:ListBucket',
    's3:ListBucketMultipartUploads', 's3:ListBucketVersions', 's3:GetAccountPublicAccessBlock',
    's3:GetBucketAcl', 's3:GetBucketLocation', 's3:GetBucketLogging',
    's3:GetBucketObjectLockConfiguration', 's3:GetBucketPolicy', 's3:GetBucketPublicAccessBlock',
    's3:GetBucketVersioning', 's3:GetEncryptionConfiguration', 's3:GetLifecycleConfiguration',
    's3:GetReplicationConfiguration', 'iam:List*', 'iam:Get*', 'iam:SimulatePrincipalPolicy',
    'lambda:List*', 'lambda:GetPolicy', 'elasticloadbalancing:Describe*', 'route53:List*',
    'cloudwatch:Describe*', 'cloudwatch:List*', 'cloudwatch:GetMetricStatistics',
    'cloudwatch:GetMetricData', 'cloudfront:ListDistributions', 'logs:DescribeLogGroups',
    'backup:List*', 'backup:GetBackupPlan', 'budgets:ViewBudget', 'dynamodb:List*',
    'dynamodb:Describe*', 'wafv2:ListWebACLs', 'wafv2:ListResourcesForWebACL', 'wafv2:GetWebACL',
    'wafv2:GetLoggingConfiguration', 'cloudtrail:DescribeTrails', 'cloudtrail:GetTrailStatus',
    'guardduty:List*', 'guardduty:Get*', 'config:Describe*', 'secretsmanager:List*',
    'secretsmanager:Describe*', 'kms:List*', 'kms:Describe*', 'kms:GetKeyRotationStatus', 'acm:List*',
    'acm:Describe*', 'elasticache:Describe*', 'sns:ListTopics', 'sns:GetTopicAttributes',
    'sqs:ListQueues', 'sqs:GetQueueAttributes', 'ecs:List*', 'ecs:Describe*',
    'ssm:DescribeInstanceInformation', 'ssm:DescribeInstancePatchStates', 'bedrock:ListCustomModels',
    'bedrock:ListEnforcedGuardrailsConfiguration', 'bedrock:ListFoundationModels',
    'bedrock:ListGuardrails', 'bedrock:ListInferenceProfiles',
    'bedrock:ListProvisionedModelThroughputs', 'bedrock:GetCustomModel',
    'bedrock:GetModelInvocationLoggingConfiguration', 'sagemaker:List*', 'sagemaker:Describe*',
    'eks:List*', 'eks:Describe*', 'ecr-public:Describe*', 'es:List*', 'es:Describe*',
    'redshift:Describe*', 'organizations:ListAccounts', 'organizations:DescribeOrganization',
    'organizations:DescribeEffectivePolicy', 'sts:GetCallerIdentity', 'servicequotas:ListServiceQuotas',
    'apigateway:GET', 'logs:StartQuery', 'logs:GetQueryResults', 'logs:StopQuery',
)

_IAM_ACTION = re.compile(r'`([a-z0-9-]+:[A-Za-z0-9*]+)`')


def _added_since_3130(policy_check):
    return [a for a in policy_check.documented_actions() if not policy_check.is_covered(a, _POLICY_3130)]


def _upgrade_notes_since_3130():
    """The "Upgrade notes" sections of every version above 3.13.0."""
    newer = _read('docs', 'RELEASE_NOTES.md').split('\n## Version 3.13.0 ', 1)[0]
    return [section.split('\n### Upgrade notes', 1)[1].split('\n### ', 1)[0]
            for section in newer.split('\n## Version ')[1:] if '\n### Upgrade notes' in section]


def _iam_bullet_3131():
    section = _read('docs', 'RELEASE_NOTES.md').split('\n## Version 3.13.1 ', 1)[1].split('\n## Version ', 1)[0]
    notes = section.split('\n### Upgrade notes', 1)[1].split('\n### ', 1)[0]
    return notes.split('- **New IAM permissions:**', 1)[1].split('\n- **', 1)[0]


def _stated_count(bullet):
    return int(re.search(r'(\d+) actions the 3\.13\.0 policy did not grant', bullet).group(1))


def test_frozen_3130_policy_is_older_than_the_documented_one(policy_check):
    """The baseline really is an older policy: the 3.13.1 one adds actions."""
    assert len(_POLICY_3130) == len(set(_POLICY_3130)) == 96
    assert _added_since_3130(policy_check)


def test_every_action_added_since_3130_is_in_the_upgrade_notes(policy_check):
    """Bug: the 3.13.1 upgrade notes named 2 new permissions; the policy added 10
    (the 8 waf-001 dependent actions were missing), so a role built from the
    3.13.0 policy hit AccessDenied after the upgrade."""
    notes = '\n'.join(_upgrade_notes_since_3130())
    missing = [a for a in _added_since_3130(policy_check) if f'`{a}`' not in notes]
    assert missing == []


def test_3131_iam_bullet_count_matches_the_actions_it_names(policy_check):
    bullet = _iam_bullet_3131()
    named = set(_IAM_ACTION.findall(bullet))
    assert named <= set(_added_since_3130(policy_check))   # only actions 3.13.0 did not grant
    assert _stated_count(bullet) == len(named)


def test_documentation_upgrade_paragraph_does_not_say_old_roles_keep_working(policy_check):
    """Bug: DOCUMENTATION.md said a role built from the old policy "keeps
    working", while the policy grants actions the old ones did not."""
    section = _read('docs', 'DOCUMENTATION.md').split('### Required Permissions', 1)[1].split('\n## ', 1)[0]
    assert 'keeps working' not in section
    paragraph = section.split('\nUpgrading', 1)[1].split('\n\n', 1)[0]
    assert 'does not keep working' in paragraph and '(RELEASE_NOTES.md)' in paragraph
    count = int(re.search(r'3\.13\.1 adds (\d+) to the 3\.13\.0 policy', paragraph).group(1))
    assert count == _stated_count(_iam_bullet_3131()) == len(set(_IAM_ACTION.findall(_iam_bullet_3131())))


# --------------------------------------------------------------------------
# 2. tests/test_packaging.py: copying a non-git tree into a folder inside it
# --------------------------------------------------------------------------

def _files(directory):
    return sorted(os.path.relpath(os.path.join(d, f), directory).replace(os.sep, '/')
                  for d, _, names in os.walk(directory) for f in names)


@pytest.fixture
def tiny_tree(tmp_path, monkeypatch):
    """A 3-file source tree that is not a git checkout (an sdist)."""
    from tests import test_packaging
    root = tmp_path / "tree"
    (root / "kosty").mkdir(parents=True)
    (root / "setup.py").write_text("x", encoding="utf-8")
    (root / "kosty" / "a.py").write_text("x", encoding="utf-8")
    (root / "docs").mkdir()
    (root / "docs" / "b.md").write_text("x", encoding="utf-8")
    (root / "build").mkdir()
    (root / "build" / "stale.py").write_text("x", encoding="utf-8")
    monkeypatch.setattr(test_packaging, "ROOT", str(root))
    monkeypatch.setenv("GIT_DIR", str(tmp_path / "not-a-repository"))   # `git ls-files` fails
    return test_packaging, root


def test_copy_into_a_folder_of_the_tree_does_not_copy_itself(tiny_tree):
    """Bug: with `pytest --basetemp=.tmp` in an sdist, dest (.tmp/src0) is inside
    ROOT and shutil.copytree copied it into itself until the disk was full."""
    test_packaging, root = tiny_tree
    dest = root / ".tmp" / "pytest" / "src0"
    dest.mkdir(parents=True)
    assert test_packaging._clean_source_tree(str(dest)) == str(dest)
    assert _files(dest) == ["docs/b.md", "kosty/a.py", "setup.py"]
    assert not (dest / ".tmp").exists()   # no folder holding dest is copied, even empty
    assert _files(root / ".tmp") == ["pytest/src0/docs/b.md", "pytest/src0/kosty/a.py", "pytest/src0/setup.py"]


def test_copy_keeps_a_sibling_whose_name_prefixes_dest(tiny_tree):
    """Review: '.tm' is not a folder holding '.tmp/...' (the separator matters)."""
    test_packaging, root = tiny_tree
    (root / ".tm").mkdir()
    (root / ".tm" / "x.txt").write_text("x", encoding="utf-8")
    dest = root / ".tmp" / "src0"
    dest.mkdir(parents=True)
    test_packaging._clean_source_tree(str(dest))
    assert ".tm/x.txt" in _files(dest)


def test_copy_outside_the_tree_keeps_every_source_folder(tiny_tree, tmp_path):
    test_packaging, root = tiny_tree
    (root / ".tmp").mkdir()
    (root / ".tmp" / "kept.txt").write_text("x", encoding="utf-8")
    dest = tmp_path / "src0"
    dest.mkdir()
    test_packaging._clean_source_tree(str(dest))
    assert _files(dest) == [".tmp/kept.txt", "docs/b.md", "kosty/a.py", "setup.py"]


# --------------------------------------------------------------------------
# 3. docs/MULTI_PROFILE_GUIDE.md: the output tree is what --profiles writes
# --------------------------------------------------------------------------

def test_multi_profile_output_tree_lists_every_file_written(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)   # reports are confined to the current directory (lot 169)
    from kosty.core.multi_profile_runner import MultiProfileRunner
    from kosty.core.reporter import CostOptimizationReporter
    guide = _read('docs', 'MULTI_PROFILE_GUIDE.md').split('\n## Output Structure', 1)[1]
    block = guide.split('```', 2)[1]
    documented = [line.split('── ', 1)[1].strip() for line in block.splitlines() if '── ' in line]
    profiles = sorted({m.group(1) for name in documented
                       for m in [re.match(r'kosty_audit_(.+)_\d{8}_\d{6}\.json$', name)] if m})
    assert profiles == ['customer01', 'customer02', 'production']
    runner = MultiProfileRunner.__new__(MultiProfileRunner)
    runner.profiles = profiles
    runner.errors = {}
    runner.results = {p: {"status": "success", "reporter": CostOptimizationReporter(), "errors": [],
                          "timestamp": "t", "total_issues": 0, "total_savings": 0.0} for p in profiles}
    runner.save_reports(output_format="json", output_dir=str(tmp_path))

    def shape(name):
        return re.sub(r'\d{8}_\d{6}', 'TS', name)
    assert sorted(map(shape, documented)) == sorted(map(shape, os.listdir(tmp_path)))



@pytest.mark.parametrize("stars,decided", [(6, True), (7, False)])
def test_wildcard_expansion_cap(stars, decided):
    """Lot 130 review: up to six '*' are decided, more are not (conservative)."""
    from kosty.providers.aws.policy_utils import wildcards_covered
    granted = "a*" * stars
    assert wildcards_covered(granted, lambda name: True, "*") is decided
