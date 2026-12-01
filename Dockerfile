# Stage 1: Builder
# Base images pinned by digest; Python dependencies AND the build backend
# pinned by hash (requirements-docker.txt, requirements-build.txt): every build
# installs the same files. Dependabot proposes base-image updates;
# scripts/update_docker_requirements.sh (--upgrade) refreshes the locks.
FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34 AS builder

WORKDIR /build

# /opt/venv is what ships; /opt/build only builds the kosty wheel.
RUN python -m venv /opt/venv && python -m venv /opt/build

COPY requirements-docker.txt requirements-build.txt ./
COPY setup.py pyproject.toml MANIFEST.in README.md LICENSE ./

RUN /opt/venv/bin/pip install --no-cache-dir --require-hashes -r requirements-docker.txt && \
    /opt/build/bin/pip install --no-cache-dir --require-hashes -r requirements-build.txt

COPY kosty/ ./kosty/

# No build isolation: the hashed setuptools/wheel above build the wheel, not
# whatever PyPI serves that day. MANIFEST.in ships plugins.sha256 (the plugin
# integrity manifest); without it strict_plugins refused every check.
RUN /opt/build/bin/pip wheel --no-cache-dir --no-deps --no-build-isolation -w /dist . && \
    /opt/venv/bin/pip install --no-cache-dir --no-deps --no-index /dist/kosty-*.whl && \
    /opt/venv/bin/python -c "import os, kosty; p = os.path.join(os.path.dirname(kosty.__file__), 'providers', 'aws', 'services', 'plugins.sha256'); assert os.path.exists(p), 'plugins.sha256 missing from the image'" && \
    /opt/venv/bin/python -m pip uninstall --yes pip setuptools wheel

# Stage 2: Runner (Distroless)
FROM gcr.io/distroless/python3-debian12:nonroot@sha256:7d1042ce588ab97019fe95c24ffca7bc5a82ccdac572511d5e09bda4435c89c5

COPY --from=builder --chown=nonroot:nonroot /opt/venv /opt/venv

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONPATH="/opt/venv/lib/python3.11/site-packages" \
    PYTHONUNBUFFERED=1

WORKDIR /home/nonroot

USER nonroot

ENTRYPOINT ["python3", "-m", "kosty.cli"]
