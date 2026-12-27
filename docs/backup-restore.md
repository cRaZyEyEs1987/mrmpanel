# Backup and restore

Same-server rollback for upgrades, plus scheduled backups from the panel
(**Settings → Backups**). Back up **before** any `install.sh … --force` run.

> Verify restores on a test box before trusting backups for real data.
> These commands replace live data.

## Backup

```bash
sudo mrmpanel-backup
```

Creates `/var/backups/mrmpanel/mrmpanel-YYYYMMDD-HHMMSS.tar.gz` (mode `600`).
Optional path:

```bash
sudo mrmpanel-backup /root/mrmpanel-pre-upgrade.tar.gz
```

Verify an archive without restoring:

```bash
sudo mrmpanel-backup --verify /var/backups/mrmpanel/mrmpanel-….tar.gz
```

### Sending account backups to another server

Backups can be copied to another server over SSH or FTP/FTPS.

- **SSH with a key:** leave the password blank. The Backup and Backup schedule
  pages show this account's public key; add it to `~/.ssh/authorized_keys` on
  the remote server. Each account has its own key.
- **SSH with a password:** manual transfers never store it. A scheduled backup
  stores it in a root-only file. The page never shows it again; leaving the box
  blank keeps it while the destination is unchanged.

### Scheduled backups (panel)

In **Global settings → Backups**:

- Schedule: daily, weekly, or off (systemd timer `mrmpanel-backup.timer`)
- Retention count (local archives pruned after each run)
- Local directory (default `/var/backups/mrmpanel`)
- Optional offsite: rsync destination and/or `s3://` URI (requires `aws` CLI)

The admin dashboard shows last success, next run, and last error.

### User site backups (panel)

Hosting users get **Backups** in their sidebar (`/u/backups`):

- Create a per-site archive (site files + linked MariaDB/Postgres dump)
- Download, restore over the live site, or delete
- Stored under `/home/<user>/backups/` (counts toward disk quota)
- Keeps the last 5 backups per site
- Skips build caches (`node_modules`, `.next`, …); Node sites rebuild on start

Restore requires the site to still be deployed (same stack/DB engine). It stops
the site container, replaces files, imports the dump into the existing database,
then starts the container again.

### Included

- `/var/lib/mrmpanel` (secrets, features, site/domain/user metadata, SQL data
  dirs, mail config/state, Roundcube DB, PowerDNS DB, …)
- `/home/<hosting-user>` for each account under `/var/lib/mrmpanel/users/`
- `/etc/mrmpanel` (when present)
- Traefik ACME volume `mrmpanel_traefik_letsencrypt`

### Excluded

- `/opt/mrmpanel` application code (reinstall from a release/tag)
- Ephemeral webmail SSO tokens (`webmail-sso/*.json`)
- Mail log files (`mail/logs/**`)

During backup, MariaDB/Postgres/Roundcube DB/mail/DNS containers are briefly
stopped for a consistent filesystem copy; Traefik stays up when possible.

## Restore

mrmpanel must already be installed on the server (compatible version).

```bash
sudo mrmpanel-restore /var/backups/mrmpanel/mrmpanel-YYYYMMDD-HHMMSS.tar.gz
```

Non-interactive:

```bash
sudo mrmpanel-restore --yes /path/to/archive.tar.gz
```

Restore stops the panel and compose stack, replaces data/homes/certs, brings
services back up, and recreates site containers from saved metadata.

## Restore soak checklist

Run after restore on a scratch VM (or carefully on the same host):

1. `curl -sS http://127.0.0.1:8080/health` — version and features look right
2. Open the panel UI over HTTPS on the server hostname; sign in
3. Hit one site with `curl -sS -H 'Host: site.example' http://127.0.0.1/` → HTTP 200
4. If mail is enabled: webmail SSO or IMAP login for one mailbox
5. If DNS is enabled: `dig @127.0.0.1 SOA example.com` returns this server’s SOA

## Pin an exact release

Default install is **latest**. To reproduce a specific build:

```bash
export MRMPANEL_VERSION=0.2.6
curl -fsSL https://mrmpanel.hostingandstuff.online/install.sh | sudo bash -s -- --all
```

Always run `sudo mrmpanel-backup` before `--force` upgrades.

Rollback pin for pre-0.2 trees: tag `v0.1.45`.
