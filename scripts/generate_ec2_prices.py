#!/usr/bin/env python3
"""Regenerate kosty/providers/aws/services/_ec2_prices.py, the EC2 On-Demand price table.

The current-generation instance types of us-east-1, Linux, shared tenancy, no pre-installed
software, $/hour, from the public AWS price list the EC2 On-Demand pricing page reads
(https://aws.amazon.com/ec2/pricing/on-demand/): one JSON file per region and operating
system, whose manifest names its source ("ec2-ondemand-without-sec-sel": On-Demand, shared
tenancy, without SQL Server / other pre-installed software) and its publication date. It
does not list the previous generations (a1, c1, c3, cr1, d2, g2, i2, m1, m2, m3, r3, t1,
u-9tb1 / u-12tb1 / u-18tb1 / u-24tb1): they are not in the table ("price unknown").

    python scripts/generate_ec2_prices.py                       # fetch PRICE_LIST_URL, rewrite the module
    python scripts/generate_ec2_prices.py --input FILE          # from a saved copy of it (gzip or not)
    python scripts/generate_ec2_prices.py --input FILE --check  # exit 1 if the module differs

Exit 2, nothing written, when the file is not the expected price list (another source, a
price that is not a positive number, no publication date ...) or when the table would have
fewer than MIN_TYPES types or lose more than a tenth of the committed one's (--allow-shrink
to accept that). The module stores each family on one line ("size price size price ...");
the price is the price list's, trailing zeros dropped, so float() gives back the price list's
value exactly. The tests never fetch anything: they run this script on small fixtures
(tests/test_regress_lot190_cost.py).
"""

import argparse
import ast
import decimal
import gzip
import json
import os
import sys
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
MODULE_PATH = os.path.join(ROOT, 'kosty', 'providers', 'aws', 'services', '_ec2_prices.py')

LOCATION = 'US East (N. Virginia)'
SOURCE = 'ec2-ondemand-without-sec-sel'
PRICE_LIST_URL = ('https://b0.p.awsstatic.com/pricing/2.0/meteredUnitMaps/ec2/USD/current/'
                  'ec2-ondemand-without-sec-sel/US%20East%20(N.%20Virginia)/Linux/index.json')
# What every record must say: the file is already filtered, a record that is not is an error
EXPECTED = {'Location': LOCATION, 'Operating System': 'Linux', 'Pre Installed S/W': 'NA',
            'License Model': 'No License required'}
MIN_TYPES = 1000          # a smaller table is not the us-east-1 price list
MAX_SHRINK = 0.9          # nor one that drops more than a tenth of the committed table
_NAMED = {'nano': 1 / 16, 'micro': 1 / 8, 'small': 1 / 4, 'medium': 1 / 2, 'large': 1, 'xlarge': 2}
WIDTH = 110


class PriceListError(ValueError):
    """The file is not the expected price list."""


def size_order(size: str):
    """Sort key of a size: 'large' units (xlarge 2, 4xlarge 8, metal-24xl 48), bare metal last."""
    if size in _NAMED:
        return (_NAMED[size], 0, size)
    if size.endswith('xlarge') and size[:-6].isdigit():
        return (int(size[:-6]) * 2, 0, size)
    if size.startswith('metal-') and size.endswith('xl') and size[6:-2].isdigit():
        return (int(size[6:-2]) * 2, 1, size)
    return (float('inf'), 1, size)


def _price_text(value, where: str) -> str:
    """'0.0255000000' -> '0.0255', '4.0000000000' -> '4'; PriceListError for a price that is
    not a positive number."""
    try:
        price = decimal.Decimal(value)
    except (decimal.InvalidOperation, TypeError, ValueError):
        raise PriceListError(f"{where}: price {value!r} is not a number") from None
    if not price.is_finite() or price <= 0:
        raise PriceListError(f"{where}: price {value!r}")
    return format(price.normalize(), 'f')


def parse(document: dict):
    """(publication date, {instance type: price text}) of a price list document."""
    manifest = document.get('manifest') or {}
    if manifest.get('source') != SOURCE or manifest.get('currencyCode') != 'USD':
        raise PriceListError(f"not the {SOURCE} USD price list: manifest {manifest!r}")
    published = manifest.get('hawkFilePublicationDate')
    if not published:
        raise PriceListError("the price list has no hawkFilePublicationDate")
    regions = document.get('regions') or {}
    if list(regions) != [LOCATION]:
        raise PriceListError(f"expected only {LOCATION!r}, got {sorted(regions)}")
    prices = {}
    for key, record in regions[LOCATION].items():
        wrong = {field: record.get(field) for field, value in EXPECTED.items() if record.get(field) != value}
        if wrong:
            raise PriceListError(f"{key}: {wrong}")
        instance_type, price = record.get('Instance Type') or '', _price_text(record.get('price'), key)
        if '.' not in instance_type:
            raise PriceListError(f"{key}: instance type {instance_type!r}")
        if prices.get(instance_type, price) != price:
            raise PriceListError(f"{instance_type}: two prices, {prices[instance_type]} and {price}")
        prices[instance_type] = price
    if not prices:
        raise PriceListError("no instance type")
    return published, prices


def render(published: str, prices: dict) -> str:
    """The text of _ec2_prices.py."""
    families = {}
    for instance_type in prices:
        family, size = instance_type.split('.', 1)
        families.setdefault(family, []).append(size)
    lines = [
        '"""EC2 On-Demand prices, us-east-1, Linux, shared tenancy, no pre-installed software, $/hour.',
        '',
        'GENERATED by scripts/generate_ec2_prices.py from the public AWS price list of the EC2',
        'On-Demand pricing page: do not edit by hand, run the script again.',
        f'{PRICE_LIST_URL}',
        f'Published {published} (the file\'s hawkFilePublicationDate): {len(prices)} instance types,',
        f'{len(families)} families, the current generations only (the page does not list a1, c1, c3,',
        'cr1, d2, g2, i2, m1, m2, m3, r3, t1, u-9tb1 / u-12tb1 / u-18tb1 / u-24tb1: not priced here).',
        '"""',
        '',
        f'PUBLISHED = {published!r}',
        '',
        '# family -> "size price size price ...", smallest size first',
        '_FAMILIES = {',
    ]
    for family in sorted(families):
        pairs = [f'{size} {prices[f"{family}.{size}"]}' for size in sorted(families[family], key=size_order)]
        head = f'    {family!r}: '
        chunks, current = [], ''
        for pair in pairs:
            candidate = f'{current} {pair}' if current else pair
            if current and len(head) + len(candidate) + 4 > WIDTH:
                chunks.append(current + ' ')
                current = pair
            else:
                current = candidate
        chunks.append(current)
        if len(chunks) == 1:
            lines.append(f'{head}{chunks[0]!r},')
        else:
            indent = ' ' * (len(head) + 1)
            lines.append(f'{head}({chunks[0]!r}')
            lines.extend(f'{indent}{chunk!r}' for chunk in chunks[1:-1])
            lines.append(f'{indent}{chunks[-1]!r}),')
    lines += [
        '}',
        '',
        '',
        'def _table() -> dict:',
        '    table = {}',
        '    for family, text in _FAMILIES.items():',
        '        words = text.split()',
        '        for size, price in zip(words[0::2], words[1::2]):',
        "            table[f'{family}.{size}'] = float(price)",
        '    return table',
        '',
        '',
        '# instance type -> $/hour',
        'EC2_LIST_HOURLY: dict = _table()',
        '',
    ]
    return '\n'.join(lines)


def committed_count(path: str):
    """Number of types of the module at *path* (its _FAMILIES literal), None without one."""
    try:
        with open(path, encoding='utf-8') as handle:
            tree = ast.parse(handle.read())
    except (OSError, SyntaxError, ValueError):
        return None
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, 'id', None) == '_FAMILIES' for t in node.targets):
            try:
                families = ast.literal_eval(node.value)
            except ValueError:
                return None
            return sum(len(str(text).split()) // 2 for text in families.values())
    return None


def load(path=None) -> dict:
    """The price list document, from *path* or fetched from PRICE_LIST_URL. CloudFront serves
    it gzip-encoded whatever the request asks: decompressed when the answer says so
    (Content-Encoding) or starts with the gzip magic number (a saved .gz copy too)."""
    if path:
        with open(path, 'rb') as handle:
            data = handle.read()
        encoding = ''
    else:
        with urllib.request.urlopen(PRICE_LIST_URL, timeout=60) as response:   # public, no credentials
            data = response.read()
            encoding = str((getattr(response, 'headers', None) or {}).get('Content-Encoding') or '')
    if encoding.lower() == 'gzip' or data[:2] == b'\x1f\x8b':
        data = gzip.decompress(data)
    return json.loads(data.decode('utf-8'))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n', 1)[0])
    parser.add_argument('--input', help='a saved copy of the price list (default: fetch PRICE_LIST_URL)')
    parser.add_argument('--check', action='store_true', help='exit 1 if the module differs, write nothing')
    parser.add_argument('--allow-shrink', action='store_true', help='accept a table with far fewer types')
    parser.add_argument('--output', default=MODULE_PATH, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        published, prices = parse(load(args.input))
        before = committed_count(args.output)
        if len(prices) < MIN_TYPES or (before and len(prices) < before * MAX_SHRINK and not args.allow_shrink):
            raise PriceListError(f"{len(prices)} instance types (the module has {before}): not written "
                                 f"(--allow-shrink to accept it)")
    except (PriceListError, KeyError, OSError, ValueError, EOFError, AttributeError) as exc:
        print(f'generate_ec2_prices: {type(exc).__name__}: {exc}', file=sys.stderr)
        return 2
    text = render(published, prices)
    if args.check:
        try:
            with open(args.output, encoding='utf-8') as handle:
                current = handle.read()
        except OSError:
            current = None
        if current != text:
            print(f'{os.path.relpath(args.output, ROOT)} differs from the price list: run without --check')
            return 1
        print(f'{os.path.relpath(args.output, ROOT)}: {len(prices)} instance types, up to date')
        return 0
    with open(args.output, 'w', encoding='utf-8', newline='\n') as handle:
        handle.write(text)
    print(f'Written {len(prices)} instance types to {os.path.relpath(args.output, ROOT)}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
