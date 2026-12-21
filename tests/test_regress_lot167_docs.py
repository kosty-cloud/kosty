"""Regression tests for lot 167 (3.13.1, audit 42, docs / CI):

1. (D1) The Costs upgrade note said that, the Blue/Green deployments unreadable, no MySQL,
   MariaDB, PostgreSQL or Aurora database is reported, while the instances of a Multi-AZ DB
   cluster and RDS Custom still are.
2. (D2) The lb-001 note said fixed-response / redirect load balancers are no longer reported:
   3.13.0 already skipped those without a target group; "No registered targets ($16.43)" is
   $9.13 for a Gateway Load Balancer.
3. (D3) The 3.13.0 column of tests/test_regress_lot164_docs.py skipped in CI: the checkout
   fetched one commit and no tag (the release workflows' test jobs too: lot 169).
"""

import os
import re

import yaml

from tests.test_regress_lot137_docs import _flat, _notes_and_bullets, _notes_groups

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _tests_workflow():
    with open(os.path.join(ROOT, '.github', 'workflows', 'tests.yml'), encoding='utf-8') as fh:
        return yaml.safe_load(fh)


def test_blue_green_unreadable_note_names_what_is_still_judged():
    costs = _flat(_notes_groups(_notes_and_bullets()[0])['Costs'])
    assert '(Oracle, SQL Server and Db2 still are)' not in costs
    assert ('no RDS for MySQL, MariaDB or PostgreSQL DB instance or Aurora database is reported idle, unused '
            'or oversized (Oracle, SQL Server, Db2, RDS Custom and the instances of a Multi-AZ DB cluster, '
            'which have no Blue/Green deployment, still are)') in costs


def test_lb001_note_measured_against_3130():
    findings = _flat(_notes_groups(_notes_and_bullets()[0])['Findings that change'])
    assert 'load balancers that only answer with fixed responses or redirects are no longer reported' \
        not in findings
    assert '"No registered targets" ($16.43, $9.13 for a Gateway Load Balancer)' in findings
    assert 'is no longer reported when target groups are attached to it or an `authenticate-*` action' in findings


def test_lb001_prices_in_the_note_are_the_checks():
    from kosty.providers.aws.services._pricing import LB_MONTHLY
    assert (LB_MONTHLY['application'], LB_MONTHLY['network'], LB_MONTHLY['gateway']) == (16.43, 16.43, 9.13)


def _workflow(name):
    with open(os.path.join(ROOT, '.github', 'workflows', name), encoding='utf-8') as fh:
        return yaml.safe_load(fh)


def test_ci_test_jobs_fetch_the_release_tags():
    """The jobs running pytest check out the history and tags (the v3.13.0 column runs), with
    actions/checkout still pinned by SHA and the job timeouts kept. Every workflow (lot 169:
    the test jobs of publish.yml and docker-publish.yml, run before a release is published,
    skipped the v3.13.0 column too)."""
    names = sorted(os.listdir(os.path.join(ROOT, '.github', 'workflows')))
    assert names == ['docker-publish.yml', 'publish.yml', 'tests.yml']
    found = {}
    for workflow in names:
        jobs = _workflow(workflow)['jobs']
        runs_pytest = [name for name, job in jobs.items()
                       if any('pytest' in str(step.get('run', '')) for step in job['steps'])]
        found[workflow] = sorted(runs_pytest)
        for name in runs_pytest:
            job = jobs[name]
            checkout = [step for step in job['steps'] if str(step.get('uses', '')).startswith('actions/checkout@')]
            assert len(checkout) == 1, (workflow, name)
            assert re.fullmatch(r'actions/checkout@[0-9a-f]{40}', checkout[0]['uses']), (workflow, name)
            assert checkout[0].get('with', {}).get('fetch-depth') == 0, (workflow, name)
            assert job['timeout-minutes'] == 20, (workflow, name)
    assert found == {'docker-publish.yml': ['test'], 'publish.yml': ['test'], 'tests.yml': ['minimum-versions', 'test']}
    # the image build needs no history
    docker = _tests_workflow()['jobs']['docker-build']['steps'][0]
    assert docker['uses'].startswith('actions/checkout@') and 'with' not in docker
