#!/usr/bin/env python3
"""Regenerate the generated sections of docs/CLI_REFERENCE.md and docs/SERVICES.md.

- CLI_REFERENCE.md: the per-service command list, from the click command tree
  (kosty.cli.cli): command names, threshold options, descriptions.
- SERVICES.md: the check catalogue, from the check registry: every check id,
  its type, description, and the CLI command that runs it.

Both are rebuilt between GENERATED markers so they cannot drift from the code:

    python scripts/generate_cli_reference.py          # rewrite the sections
    python scripts/generate_cli_reference.py --check  # exit 1 if out of date

tests/test_docs_cli_consistency.py runs the --check mode.
"""

import os
import sys

import click

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

DOC_PATH = os.path.join(ROOT, 'docs', 'CLI_REFERENCE.md')
BEGIN = '<!-- BEGIN GENERATED: service commands (scripts/generate_cli_reference.py) -->'
END = '<!-- END GENERATED: service commands -->'

# Options every service command shares (documented once under "Common Parameters").
COMMON = {'profile', 'output', 'save_to', 'allow_outside_cwd', 'regions', 'max_workers', 'region',
          'organization', 'cross_account_role', 'org_admin_account_id', 'verbose', 'debug', 'help'}

AUDIT_ORDER = ('audit', 'cost-audit', 'security-audit')

TITLES = {
    'ec2': 'EC2', 's3': 'S3', 'rds': 'RDS', 'lambda': 'Lambda', 'ebs': 'EBS', 'iam': 'IAM', 'eip': 'Elastic IP',
    'lb': 'Load Balancer', 'nat': 'NAT Gateway', 'sg': 'Security Groups', 'cloudwatch': 'CloudWatch',
    'dynamodb': 'DynamoDB', 'route53': 'Route 53', 'apigateway': 'API Gateway', 'backup': 'AWS Backup',
    'snapshots': 'EBS Snapshots', 'waf': 'WAFv2', 'cloudtrail': 'CloudTrail', 'vpc': 'VPC',
    'guardduty': 'GuardDuty', 'config': 'AWS Config', 'awsconfig': 'AWS Config', 'secretsmanager': 'Secrets Manager', 'kms': 'KMS',
    'acm': 'ACM', 'elasticache': 'ElastiCache', 'sns': 'SNS', 'sqs': 'SQS', 'ecs': 'ECS', 'ssm': 'SSM',
}


def _options(command):
    parts = []
    for param in command.params:
        if not isinstance(param, click.Option) or param.name in COMMON:
            continue
        flag = max(param.opts, key=len)
        if param.is_flag:
            parts.append(f'[{flag}]')
        else:
            parts.append(f'[{flag} {param.type.name.upper() if hasattr(param.type, "name") else "VALUE"}]')
    return ' '.join(parts)


def _help(command):
    text = (command.help or command.short_help or '').strip().splitlines()
    return text[0].strip() if text else ''


def _line(prefix, name, command):
    opts = _options(command)
    cmd = f'{prefix} {name}' + (f' {opts}' if opts else '')
    return cmd, _help(command)


def _block(rows):
    width = max(len(cmd) for cmd, _ in rows)
    lines = ['```bash']
    for cmd, desc in rows:
        lines.append(f'{cmd.ljust(width)}  # {desc}' if desc else cmd)
    lines.append('```')
    return lines


def _group_section(prefix, group, title, heading='###'):
    names = list(group.commands)
    audits = [n for n in AUDIT_ORDER if n in names]
    checks = sorted(n for n in names if n not in audits and not isinstance(group.commands[n], click.Group))
    subgroups = sorted(n for n in names if isinstance(group.commands[n], click.Group))
    total = len(audits) + len(checks)
    out = [f'{heading} {title} — `{prefix}` ({total} commands)', '']
    if audits:
        out += ['**Audit commands**', ''] + _block([_line(prefix, n, group.commands[n]) for n in audits]) + ['']
    if checks:
        out += ['**Individual checks**', ''] + _block([_line(prefix, n, group.commands[n]) for n in checks]) + ['']
    for sub in subgroups:
        sub_group = group.commands[sub]
        out += _group_section(f'{prefix} {sub}', sub_group, f'{title} / {sub}', heading + '#')
    return out


def render():
    from kosty.cli import cli
    out = [BEGIN, '',
           'Every service command also accepts the common parameters listed under',
           '[Common Parameters](#-common-parameters). Thresholds left unset fall back to',
           '`kosty.yaml` `thresholds:` and then to the check default.', '']
    for name in sorted(cli.commands):
        command = cli.commands[name]
        if not isinstance(command, click.Group):
            continue
        title = TITLES.get(name, 'AI/ML (Bedrock + SageMaker)' if name == 'ai' else name.upper())
        out += _group_section(f'kosty {name}', command, title)
    out.append(END)
    return '\n'.join(out) + '\n'


SERVICES_PATH = os.path.join(ROOT, 'docs', 'SERVICES.md')
SERVICES_BEGIN = '<!-- BEGIN GENERATED: check catalogue (scripts/generate_cli_reference.py) -->'
SERVICES_END = '<!-- END GENERATED: check catalogue -->'


def _check_commands():
    """Map check_id -> CLI command that runs exactly that check."""
    import inspect
    import re
    from kosty.cli import cli
    mapping = {}

    def walk(group, prefix):
        for name, command in group.commands.items():
            if isinstance(command, click.Group):
                walk(command, f'{prefix} {name}')
                continue
            try:
                source = inspect.getsource(command.callback)
            except (OSError, TypeError):
                continue
            for check_id in re.findall(r"check_id=['\"]([\w-]+)['\"]", source):
                mapping.setdefault(check_id, f'{prefix} {name}')
    walk(cli, 'kosty')
    return mapping


def render_services():
    from kosty.core.loader import PluginLoader
    from kosty.core.registry import registry
    PluginLoader().load_directory(os.path.join(ROOT, 'kosty', 'providers', 'aws', 'services'))
    checks = registry.get_checks_by_provider('aws')
    commands = _check_commands()
    by_service = {}
    for check in checks:
        by_service.setdefault(check['metadata'].service, []).append(check['metadata'])
    out = [SERVICES_BEGIN, '',
           f'{len(by_service)} services, {len(checks)} checks. "Scope: global" checks run once per scan;',
           'the others run in every scanned region. `--deep` marks checks that only run with `--deep`.', '']
    for service in sorted(by_service, key=str.lower):
        metas = sorted(by_service[service], key=lambda m: m.check_id)
        out += [f'### {service} ({len(metas)} check{"s" if len(metas) != 1 else ""})', '',
                '| Check ID | CLI command | Type | Scope | Description |',
                '|----------|-------------|------|-------|-------------|']
        for m in metas:
            cmd = commands.get(m.check_id)
            cmd = f'`{cmd}`' if cmd else '—'
            scope = m.region_scope + (' · --deep' if m.requires_deep else '')
            desc = (m.description or '').replace('|', '\\|')
            out.append(f'| `{m.check_id}` | {cmd} | {m.finding_type.value} | {scope} | {desc} |')
        out.append('')
    out.append(SERVICES_END)
    return '\n'.join(out) + '\n'


def _replace_section(path, begin, end, body):
    with open(path, encoding='utf-8') as fh:
        doc = fh.read()
    if begin not in doc or end not in doc:
        raise SystemExit(f'{path}: generated-section markers not found')
    head, rest = doc.split(begin, 1)
    _, tail = rest.split(end, 1)
    return doc, head + body.rstrip('\n') + tail


def main(argv):
    targets = [
        (DOC_PATH,) + _replace_section(DOC_PATH, BEGIN, END, render()),
        (SERVICES_PATH,) + _replace_section(SERVICES_PATH, SERVICES_BEGIN, SERVICES_END, render_services()),
    ]
    stale = [path for path, current, new in targets if current != new]
    if '--check' in argv:
        for path in stale:
            print(f'{os.path.relpath(path, ROOT)} is out of date: run python scripts/generate_cli_reference.py')
        return 1 if stale else 0
    for path, current, new in targets:
        if current != new:
            with open(path, 'w', encoding='utf-8') as fh:
                fh.write(new)
            print(f'Updated {path}')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
