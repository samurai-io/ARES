FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tshark \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --upgrade pip \
    && pip install 'cryptography>=45,<47' \
    && useradd --system --no-create-home --shell /usr/sbin/nologin analyzer

WORKDIR /app
COPY capture_analyzer.py /app/capture_analyzer.py
COPY start-analyzer.sh /usr/local/bin/start-analyzer
RUN chmod 0755 /usr/local/bin/start-analyzer
USER analyzer
ENTRYPOINT ["/usr/local/bin/start-analyzer"]
