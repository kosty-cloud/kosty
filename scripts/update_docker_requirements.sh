#!/bin/sh
# Refresh the locks the Docker image installs with pip --require-hashes:
#   requirements-docker.txt  runtime dependencies (from requirements.txt)
#   requirements-build.txt   build backend of kosty (from requirements-build.in)
# Python 3.11 is the runtime of the distroless image. Run after changing
# requirements.txt / pyproject's build-system (keeps the other pins), or with
# --upgrade to take every update into the image (--upgrade-package NAME for
# one); commit the result. Arguments are passed to pip-compile.
set -e
cd "$(dirname "$0")/.."
uvx --python 3.11 --from pip-tools pip-compile --quiet --generate-hashes --allow-unsafe \
    --no-strip-extras --output-file requirements-docker.txt "$@" requirements.txt
uvx --python 3.11 --from pip-tools pip-compile --quiet --generate-hashes --allow-unsafe \
    --no-strip-extras --output-file requirements-build.txt "$@" requirements-build.in
