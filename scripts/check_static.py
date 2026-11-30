"""CI static gate: undefined names and syntax errors (pyflakes), nothing else.

The gate used to be `pyflakes kosty | grep "undefined name|syntax"`: a missing
or crashing pyflakes printed nothing to grep, so the step passed. Here pyflakes
is imported (a missing module fails) and its report is filtered in Python.
Other pyflakes warnings (unused imports ...) are not gated.

Usage: python scripts/check_static.py [PATH ...]   (default: kosty)
"""

import io
import sys

from pyflakes.api import checkRecursive
from pyflakes.reporter import Reporter

GATED = ('undefined name', 'syntax', 'invalid syntax', 'unexpected indent', 'problem decoding source')


def main(paths) -> int:
    out, err = io.StringIO(), io.StringIO()
    checkRecursive(paths, Reporter(out, err))
    problems = [line for line in (out.getvalue() + err.getvalue()).splitlines()
                if any(marker in line.lower() for marker in GATED)]
    for line in problems:
        print(line)
    if problems:
        print(f"pyflakes: {len(problems)} undefined name(s) or syntax error(s)")
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:] or ['kosty']))
