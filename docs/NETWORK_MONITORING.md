# Passive network monitoring

ARES X can consume alert and anomaly events from a Suricata sensor and display them in the Overview dashboard and a dedicated Packet Tracker page. The optional sensor profile is disabled by default. It runs in passive IDS mode on one explicitly configured Linux host interface; it does not block traffic or run target-directed actions.

Suricata writes EVE JSON alert records with signature, severity, protocol, and network endpoint metadata ([EVE JSON format](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html)). ARES reads only `alert` and `anomaly` records, stores normalized metadata, and does not retain packet payloads or PCAP files. The dashboard highlights every Suricata alert/anomaly in red as suspicious for analyst review. A signature match is not proof that the source is an attacker or that exploitation succeeded. No alerts means only that the configured sensor reported no matching events; it is not proof of clean traffic.

For a specific alert, an authorized user may request a separately approved, bounded packet capture. That opt-in flow stores an encrypted PCAPNG temporarily; see [Production operations](PRODUCTION_OPERATIONS.md#approved-packet-capture). Normal Suricata ingestion remains metadata-only.

An optional Zeek profile can observe the same authorized interface and add tenant-scoped connection, DNS, TLS, and notice summaries to the Packet Tracker and Cases pages. It stores selected JSON metadata, not packet payloads or PCAP. DNS names, TLS server names, and notice messages can identify users or services, so Zeek records have a shorter default retention of seven days. Enable only where network monitoring is authorized and adjust retention to your policy.

## Enable on an authorized Linux server

1. Deploy the base production stack and create the initial workspace first, following [server deployment](SERVER_DEPLOYMENT.md).
2. Find the workspace UUID and select an interface that the organization authorizes ARES to monitor. The server interface must see the desired traffic; use a switch mirror/SPAN or another authorized feed when needed.

   ```sh
   docker compose --env-file .env.production -f docker-compose.yml -f docker-compose.prod.yml exec -T postgres psql -U ares -d ares -c 'SELECT id, name FROM tenants;'
   ip -brief link
   ```

3. Edit the private `.env.production` file and set the selected values:

   ```dotenv
   ARES_SENSOR_ENABLED=true
   ARES_SENSOR_TENANT_ID=<workspace-uuid>
   ARES_SENSOR_INTERFACE=<authorized-linux-interface>
   ARES_SENSOR_UPDATE_RULES=true
   ARES_SENSOR_RETENTION_DAYS=30
   ```

   One sensor is assigned to one workspace in this milestone. The sensor profile uses the OISF Suricata stable package source documented for Ubuntu ([official installation guide](https://docs.suricata.io/en/latest/install/ubuntu.html)). Rule updates run on sensor startup; set `ARES_SENSOR_UPDATE_RULES=false` only when the authorized server has preloaded rules in its persistent rules volume. The container grants only its packet-capture/network-management capabilities plus those needed to prepare storage and drop Suricata privileges; it runs in passive mode.

4. Start the API with the configured tenant and the optional sensor profile:

   ```sh
   docker compose --profile sensor --env-file .env.production -f docker-compose.yml -f docker-compose.prod.yml up -d --build api sensor
   docker compose --profile sensor --env-file .env.production -f docker-compose.yml -f docker-compose.prod.yml ps
   ```

   To start both passive IDS and Zeek metadata collection, also enable the Zeek profile:

   ```sh
   docker compose --profile sensor --profile zeek --env-file .env.production -f docker-compose.yml -f docker-compose.prod.yml up -d --build api sensor zeek
   ```

   The production Compose override passes the sensor enablement, workspace, interface, heartbeat, and retention settings into the API. Without those settings the collectors can run while the dashboard still reports the sensor as disabled or unassigned.

## Local machine setup

On the ARES development machine checked on 2026-12-12, `usb0` is the only interface with an IP address; `eth0` and `wlan0` are down. This is a USB network uplink. Selecting `usb0` lets the sensor inspect packets visible to this host on that link. It does not provide a network-wide view of other company devices. For a segment-wide SOC feed, connect an authorized switch mirror/SPAN or TAP to a dedicated sensor interface and select that interface instead.

Before enabling collection, obtain the active workspace UUID from the running ARES database and use that same UUID for both `ARES_SENSOR_TENANT_ID` and `ARES_ZEEK_TENANT_ID`. Do not copy an ID from an old SQLite snapshot unless it matches the running workspace. Set `ARES_SENSOR_INTERFACE=usb0` only if this remains the intended authorized interface. Start with `--profile sensor`; add `--profile zeek` only when connection, DNS, and TLS metadata collection is approved. Once the Docker daemon is available to the current user, rebuild and start the services using the commands above. Confirm the UI reports an active heartbeat before relying on observations.

The current development session cannot start or inspect Docker services because `/var/run/docker.sock` denies access to the `samurai` user. A Docker administrator must grant the needed local Docker access or run the Compose commands. The collector also needs host packet-capture capabilities; this access is limited to the selected host interface and does not make ARES a full Wireshark packet decoder. The Packet Tracker is a live, metadata-focused SOC view; packet payload inspection remains a separately approved bounded capture.

The Overview reports the sensor heartbeat and refreshes every five seconds. The Packet Tracker refreshes every three seconds, combines up to 200 recent Suricata detections and 200 Zeek metadata observations, and supports time, source, event type, severity, and text filters plus CSV export. Zeek connection packet/byte counts populate the flow rows and a short top-endpoint list based only on those loaded rows. Suricata rotates the alert-only EVE file hourly and removes files older than 48 hours; the API reads retained alert metadata and deduplicates records already in PostgreSQL. The API prunes normalized events older than the configured retention period (1–365 days; default 30). PostgreSQL tenant isolation keeps one workspace from reading another workspace's events.

## What the dashboard shows

- Red rows contain Suricata alert/anomaly signatures, the reported source and destination IP/port, protocol, category, timestamp, and expandable signature/flow metadata.
- The Packet Tracker merges Suricata alert records with Zeek connection, DNS, TLS, and notice metadata into one searchable timeline. High and critical labels remain review cues, while ordinary Zeek connections are displayed as context rather than threat verdicts.
- Analysts can open a case from a tracker observation. Suricata alerts can also trigger a short packet-capture request when capture is enabled; a second analyst must approve it. Exported CSV values are escaped to reduce spreadsheet formula-injection risk.
- The displayed “suspicious alerts” count covers all events ARES marks suspicious, regardless of the Suricata severity value. Severity is shown as context; a human must validate the alert before creating an incident or verified finding.
- Sensor status shows whether the configured heartbeat is current. “Offline” or “waiting” means new detections may not be arriving.
- Protocol and signature metadata provide a compact Wireshark-style investigation view, not a full packet decoder. Packet payloads are not continuously stored or streamed. Payload-level review is available only through the separately approved, bounded PCAP capture flow.

The sensor only sees packets visible on its selected interface. It cannot observe traffic hidden by network topology, host offload, encryption, or an incorrectly configured mirror. Validate the deployment on a staging network and confirm the server is authorized to monitor the selected segment. Suricata's quickstart covers interface selection and its alert/statistics outputs ([official quickstart](https://docs.suricata.io/en/latest/quickstart.html)).
