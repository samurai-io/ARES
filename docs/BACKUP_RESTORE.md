# Backup and restore

ARES keeps a logical PostgreSQL dump and evidence archive for the isolated legacy restore drill. It also configures pgBackRest for daily physical full backups and continuous PostgreSQL WAL archiving (`archive_timeout=60s`). The repository is encrypted with a separate secret. A second systemd timer snapshots that repository to the off-host Restic repository every 15 minutes under the `ares-pitr` tag. The ARES server's Restic access must be append-only; only the separate trusted repository host runs `forget` and `prune`. Its retention keeps the latest 96 PITR snapshots, then 14 daily, 8 weekly, and 12 monthly snapshots. This is not cloud WORM/object-lock storage; an immutable cloud copy remains unconfigured until a provider and retention period are selected. The off-host PITR path is designed for more frequent recovery points, but retain the agreed **24-hour RPO** until the full staging PITR drill has passed and measured the real recovery point.

Production `.env.production` contains nonsecret settings and the path to file-backed Compose secrets. The bootstrap generator writes them to `.ares-secrets`; for production, have your organization’s secret manager render the same filenames at `ARES_SECRETS_DIR`, with `ARES_SECRETS_GID` set to a group that can read the files. Compose grants each container only its required files. No provider-specific secret manager connector is included. Back up and restore these keys separately from the database: `ARES_SECRET_KEY`, PostgreSQL/app/Redis credentials, `PGBACKREST_REPO1_CIPHER_PASS`, and especially `ARES_CAPTURE_ENCRYPTION_KEY`. The backups include a nonsecret capture-key challenge; staging verifies that the recovered capture key matches it. The PITR restore drill also has to decrypt the off-host pgBackRest repository, which checks the repository key. Keep the Restic password and append-only credentials separately recoverable too.

## Create a server backup

Install Restic on the ARES Linux host (`sudo apt-get update && sudo apt-get install -y restic` on Debian/Ubuntu). For deletion-resistant backups, run a TLS-protected [Restic REST server](https://github.com/restic/rest-server) on a separate backup host with `--append-only`, authentication, and a repository directory accessible only to the server and its trusted maintenance service. Restrict network access to ARES hosts or a private VPN. Initialize the repository once on the backup host. Create `/etc/ares/restic.env` on the ARES host as root with mode `0600`:

```sh
RESTIC_REPOSITORY=rest:https://backup.example.net:8000/ares-production
RESTIC_REST_USERNAME=ares-production
RESTIC_REST_PASSWORD=<long-random-repository-login-secret>
RESTIC_PASSWORD_FILE=/etc/ares/restic-password
ARES_RESTIC_HOST=ares-production-01
```

Replace the example endpoint and credentials with your backup host's values. `RESTIC_REST_PASSWORD` authenticates the append-only repository connection; `RESTIC_PASSWORD_FILE` contains the Restic encryption password. Store the latter in `/etc/ares/restic-password` with mode `0600`. Do not commit these files. Keep the append-only service credentials on the ARES host; keep full repository deletion rights only on the separate backup host. On that backup host, create the repository directory and initialize it with the same encryption password before enabling its append-only REST service:

```sh
sudo install -d -o restic -g restic -m 0700 /srv/restic/ares-production
sudo -u restic env RESTIC_REPOSITORY=/srv/restic/ares-production \
  RESTIC_PASSWORD_FILE=/etc/ares/restic-password restic init
```

On the backup host, make the encryption password readable only by root and the trusted `restic` account so that the initial repository setup can read it: `sudo chown root:restic /etc/ares/restic-password && sudo chmod 0640 /etc/ares/restic-password`. Keep the ARES host's own copy root-only at mode `0600`.

For an interactive shell, load the trusted root-owned environment and confirm the append-only repository is reachable:

```sh
set -a
. /etc/ares/restic.env
set +a
restic snapshots
```

From the server repository root:

```sh
bash scripts/backup-server.sh
```

An optional destination directory can be supplied. Protect the secret manager credentials and key files separately; they are not included in the application data backup. When Restic is configured, it stores the encrypted off-host logical backup and PITR repository; without it, those files remain on the ARES host and are not server-loss protection.

## Enable daily backups and PITR monitoring

Create the node-exporter textfile directory and install the systemd units after `/etc/ares/restic.env` is configured:

```sh
sudo install -d -m 0755 /var/lib/node_exporter/textfile_collector
sudo cp ops/systemd/ares-backup.service ops/systemd/ares-backup.timer \
  ops/systemd/ares-pitr-health.service ops/systemd/ares-pitr-health.timer \
  ops/systemd/ares-pitr-offsite-sync.service ops/systemd/ares-pitr-offsite-sync.timer \
  /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now ares-backup.timer ares-pitr-health.timer ares-pitr-offsite-sync.timer
```

The daily backup task creates a pgBackRest full backup before collecting the logical dump and evidence archive. PITR health checks run every five minutes and alert on stale/failed WAL, old base backups, and stale off-host snapshots. The off-host sync timer runs every 15 minutes. Install these units on the ARES server, not on the Restic repository host. Retention maintenance remains on the separate repository host.

## Retention on the separate repository host

Install the maintenance script and systemd timer on the backup host, not on the ARES host. The REST server continues serving the repository in append-only mode; only this restricted, root-owned maintenance unit can prune it locally. The ARES server's append-only REST credential cannot perform these maintenance operations. Set `/etc/ares/restic-maintenance.env` to mode `0600` with the local repository directory, encryption password file, ARES snapshot host name, and the exact output of `hostname -f` for the backup host:

```sh
RESTIC_REPOSITORY=/srv/restic/ares-production
RESTIC_PASSWORD_FILE=/etc/ares/restic-password
ARES_RESTIC_HOST=ares-production-01
ARES_RESTIC_ADMIN_HOST=ares-backup-01.example.net
```

Install the unit files, then enable the weekly maintenance timer:

```sh
sudo install -o root -g root -m 0750 scripts/maintain-restic-repository.sh /usr/local/sbin/ares-restic-maintenance
sudo install -d -o root -g root -m 0700 /var/cache/ares-restic-maintenance
sudo cp ops/systemd/ares-restic-maintenance.service ops/systemd/ares-restic-maintenance.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now ares-restic-maintenance.timer
```

The maintenance command checks repository structure before pruning and requires the backup host identity to match. It keeps every snapshot from the latest 30 days so a compromised append-only client cannot cause a routine retention run to discard all recent valid recovery points. Monitor free space on the backup host; append-only access can still be abused to upload unwanted data.

## Restore

Use a staging host first. Restore replaces the current database and evidence volume. The script requires the operator to type `RESTORE`, stops the public application, restores both parts, runs migrations, and starts the stack.

```sh
bash scripts/restore-server.sh backups/YYYYMMDDTHHMMSSZ
bash scripts/server-health.sh
```

After restore, verify sign-in, workspace records, evidence hash checks, and audit history before allowing normal access. Keep multiple dated backups so a bad or incomplete snapshot can be abandoned. The Prometheus markers update only after the checksummed backup set and, for off-host, its encrypted upload complete.

## Restore PostgreSQL to a chosen time

For server-loss recovery, first restore the latest `ares-pitr` snapshot from Restic to the configured host repository path, restore the corresponding secret-manager values (including `PGBACKREST_REPO1_CIPHER_PASS`), and verify the secret recovery challenge from the latest logical backup. Then stop application access and run the guarded PITR restore with a timezone-aware UTC timestamp:

```sh
ARES_PITR_RESTORE_CONFIRM=I_ACKNOWLEDGE_REPLACING_DATABASE \
  bash scripts/restore-pitr.sh '2026-11-09 12:30:00+00'
```

The command stops the ARES services, restores the PostgreSQL data directory from pgBackRest to the chosen time, waits for recovery, then starts the application stack. It requires typing the exact restore target. Validate analyst sign-in, the recovered data boundary, evidence decryption, and monitoring before resuming normal work. The script assumes the off-host repository and required keys have already been restored to their configured paths.

To prove off-host recovery safely, run this only on a disposable staging server after a daily base backup exists:

```sh
ARES_STAGING_CONFIRM=I_ACKNOWLEDGE_STAGING_ONLY \
  bash scripts/pitr-restore-drill.sh
```

The drill writes two temporary markers, snapshots the encrypted repository to Restic, downloads that snapshot, restores it into an isolated temporary volume/network, and recovers to a time between the markers. It passes only if the earlier marker exists and the later marker does not, then removes its temporary database and table. The main staging acceptance flow runs this after the logical restore drill. Do not run it on production.

## Legacy prototype

For the retained Node/SQLite prototype, use the existing PowerShell scripts `scripts/backup.ps1` and `scripts/restore.ps1`; those cover its separate `data/` directory only.
