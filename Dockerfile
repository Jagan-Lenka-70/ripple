# Ripple: change-aware security review with decision memory.
# One image serves the web UI/API (default command) and runs as a pipeline step (`ripple scan ...`).
FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app/code/src \
    APP_PORT=8080 \
    RIPPLE_HOME=/tmp/ripple \
    LLM_PROVIDER=none

# git: lets `ripple scan --base/--head` and `--staged` read revisions from a mounted repository
RUN apt-get update \
 && apt-get install -y --no-install-recommends git \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY code/requirements.txt code/requirements.txt
RUN pip install -r code/requirements.txt

COPY pytest.ini ./
COPY code/ code/
RUN printf '#!/bin/sh\nexec python -m ripple "$@"\n' > /usr/local/bin/ripple && chmod 755 /usr/local/bin/ripple \
 && useradd --create-home --uid 10001 ripple \
 && git config --system --add safe.directory '*'

USER ripple
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/health' % os.environ.get('APP_PORT', '8080'), timeout=3)"
CMD ["python", "-m", "ripple.api"]
