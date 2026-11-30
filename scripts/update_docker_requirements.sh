#!/bin/sh
# Refresh requirements-docker.txt: the exact, hash-checked dependencies the
# Docker image installs (pip install --require-hashes). Python 3.11 is the
# runtime of the distroless image. Run after changing requirements.txt, or to
# take dependency updates into the image; commit the result.
set -e
cd "$(dirname "$0")/.."
uvx --python 3.11 --from pip-tools pip-compile --quiet --generate-hashes --allow-unsafe \
    --no-strip-extras --output-file requirements-docker.txt requirements.txt
