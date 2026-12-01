"""Allow `python -m kosty ...` (same as the `kosty` console script)."""

from kosty.cli import main

if __name__ == '__main__':
    main(prog_name='kosty')
