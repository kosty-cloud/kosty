"""CI static gate: undefined names and syntax errors (pyflakes), nothing else.

The gate used to be `pyflakes kosty | grep "undefined name|syntax"`: a missing
or crashing pyflakes printed nothing to grep, so the step passed. Here pyflakes
is imported (a missing module fails) and its report is filtered in Python.
Other pyflakes warnings (unused imports ...) are not gated.

Usage: python scripts/check_static.py [PATH ...]   (default: kosty)
"""

import io
import os
import sys

from pyflakes.api import checkRecursive
from pyflakes.reporter import Reporter

GATED = ('undefined name', 'referenced before assignment')


def main(paths) -> int:
    from pyflakes.api import iterSourceCode
    missing = [path for path in paths if not os.path.exists(path)]
    files = list(iterSourceCode([path for path in paths if os.path.exists(path)]))
    if missing or not files:
        print(f"check_static: nothing to check ({', '.join(missing) or 'no Python file'})")
        return 1
    out, err = io.StringIO(), io.StringIO()
    checkRecursive(paths, Reporter(out, err))
    # pyflakes writes syntax errors (and files it cannot decode) to the error
    # stream, with Python's own wording ("expected ':'", "'(' was never
    # closed" ...): any of them fails. Warnings: undefined names only.
    problems = [line for line in err.getvalue().splitlines() if line.strip()]
    problems += [line for line in out.getvalue().splitlines() if any(marker in line for marker in GATED)]
    for line in problems:
        print(line)
    if problems:
        print(f"pyflakes: {len(problems)} undefined name(s) or syntax error(s)")
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:] or ['kosty']))
