FROM postgres:18.6-alpine3.24

RUN apk add --no-cache pgbackrest su-exec

COPY pgbackrest.conf /etc/pgbackrest/pgbackrest.conf
COPY pgbackrest-secret-wrapper.sh /usr/local/bin/pgbackrest
COPY postgres-entrypoint-pitr.sh /usr/local/bin/postgres-entrypoint-pitr

RUN chmod 0644 /etc/pgbackrest/pgbackrest.conf \
    && mkdir -p /run/secrets \
    && chmod 0755 /usr/local/bin/pgbackrest /usr/local/bin/postgres-entrypoint-pitr

ENTRYPOINT ["/usr/local/bin/postgres-entrypoint-pitr"]
