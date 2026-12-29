# ── Stage 1: build ───────────────────────────────────────────────────────────
FROM python:3.12-slim AS builder

WORKDIR /build

# Install build dependencies
RUN pip install --no-cache-dir setuptools wheel

# Copy project files
COPY pyproject.toml README.md ./
COPY src/ ./src/

# Build wheel
RUN pip wheel --no-cache-dir --wheel-dir /wheels .

# ── Stage 2: runtime ─────────────────────────────────────────────────────────
FROM python:3.12-slim AS runtime

# Security: run as non-root user
RUN groupadd --gid 1001 trustblast && \
    useradd --uid 1001 --gid trustblast --shell /bin/bash --create-home trustblast

WORKDIR /app

# Install the wheel from the build stage
COPY --from=builder /wheels /wheels
RUN pip install --no-cache-dir --no-index --find-links=/wheels trustblast && \
    rm -rf /wheels

# Switch to non-root user
USER trustblast

# CLI image: no server component. Pass a subcommand, e.g.
#   docker run --rm -v ~/.aws:/home/trustblast/.aws:ro trustblast analyze <ARN>
ENTRYPOINT ["trustblast"]
CMD ["--help"]
