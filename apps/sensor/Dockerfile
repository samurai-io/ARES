FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates software-properties-common python3 python3-cryptography \
    && add-apt-repository -y ppa:oisf/suricata-stable \
    && apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends iproute2 python3-yaml suricata suricata-update tshark \
    && rm -rf /var/lib/apt/lists/*

COPY start-sensor.sh /usr/local/bin/start-sensor
COPY capture_worker.py /usr/local/bin/capture-worker.py
RUN chmod 0755 /usr/local/bin/start-sensor

ENTRYPOINT ["/usr/local/bin/start-sensor"]
