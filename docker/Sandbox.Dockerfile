FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    HOME=/home/auditor

RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    ripgrep \
    build-essential \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Install Node.js LTS for JS/TS target repositories (optional runtime support)
RUN curl -fsSL https://deb.nodesource.com/setup_20.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*

# Pre-install core auditing & testing utilities globally inside the image
RUN pip install --no-cache-dir \
    pytest>=8.3.0 \
    pytest-repeat>=0.9.3 \
    coverage>=7.6.0 \
    hypothesis>=6.112.0 \
    ruff>=0.7.0

# Create non-root auditor user & workspace directory
RUN groupadd -g 10001 auditor \
    && useradd -u 10001 -g auditor -m -d /home/auditor -s /bin/bash auditor \
    && mkdir -p /workspace /home/auditor/.cache/pip \
    && chown -R auditor:auditor /workspace /home/auditor

USER auditor
WORKDIR /workspace

CMD ["sleep", "infinity"]
