# syntax=docker/dockerfile:1

# ---- build stage: produce a wheel -----------------------------------------
FROM python:3.15-slim AS build

WORKDIR /src
RUN pip install --no-cache-dir build==1.2.2

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN python -m build --wheel --outdir /dist

# ---- runtime stage: wheel only, non-root -----------------------------------
FROM python:3.15-slim

LABEL org.opencontainers.image.title="CloudGuard" \
      org.opencontainers.image.description="Read-only AWS security misconfiguration scanner" \
      org.opencontainers.image.source="https://github.com/rupesh23514/cloudguard" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin app

COPY --from=build /dist/*.whl /tmp/
RUN pip install /tmp/*.whl && rm -f /tmp/*.whl

USER app
WORKDIR /home/app

# Mount credentials read-only, e.g.:
#   docker run --rm -v ~/.aws:/home/app/.aws:ro cloudguard scan --profile dev
ENTRYPOINT ["cloudguard"]
CMD ["--help"]
