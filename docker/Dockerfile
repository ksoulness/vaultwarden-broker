FROM python:3.12-slim

LABEL org.opencontainers.image.title="vaultwarden-broker" \
      org.opencontainers.image.description="Zero-plaintext secret broker (CLI + MCP) for AI agents" \
      org.opencontainers.image.source="https://github.com/ksoulness/vaultwarden-broker" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY examples ./examples

RUN pip install --no-cache-dir . \
    && useradd --create-home --shell /bin/sh broker

USER broker
ENTRYPOINT ["vb"]
CMD ["demo"]
