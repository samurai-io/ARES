FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system ares \
    && useradd --system --gid ares --home-dir /app --shell /usr/sbin/nologin ares

COPY pyproject.toml ./
COPY ares_api ./ares_api
COPY alembic.ini ./alembic.ini
COPY migrations ./migrations
RUN pip install --upgrade pip \
    && pip install .

RUN mkdir -p /var/lib/ares/evidence && chown -R ares:ares /app /var/lib/ares
USER ares
EXPOSE 8000
CMD ["uvicorn", "ares_api.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"]
