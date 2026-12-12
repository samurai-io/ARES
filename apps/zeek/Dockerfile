FROM zeek/zeek:8.0.11

COPY start-zeek.sh /usr/local/bin/start-zeek
RUN chmod 0755 /usr/local/bin/start-zeek

ENTRYPOINT ["/usr/local/bin/start-zeek"]
