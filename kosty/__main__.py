"""Allow `python -m kosty ...` (same as the `kosty` console script)."""

from kosty.cli import cli

if __name__ == '__main__':
    cli(prog_name='kosty')
