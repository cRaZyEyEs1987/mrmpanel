# mrmpanel

Docker hosting control panel for fresh Linux servers — sites, domains, mail,
databases, DNS, SSL, and webmail from one admin UI.

One host Docker engine, Traefik reverse proxy, one container per site hostname,
optional shared mail/SQL/DNS. No Docker-in-Docker.

> **Status: public beta.** mrmpanel works, but it
> is still early software — expect rough edges, test it on non-production
> servers first, and please report what breaks. Try it, break it, tell us
> what to fix.
>
> **Scope.** mrmpanel is a **single-host** Docker control panel for small
> self-hosted / lab / few-client setups. It is not a cluster product and not a
> WHMCS/billing suite. Mail delivery depends on your IP, PTR, and (recommended)
> an SMTP smarthost; verify backups with a restore soak before you rely on them.
> Use at your own risk — there is no warranty.

**Current release:** [latest on GitHub](https://github.com/cRaZyEyEs1987/mrmpanel/releases/latest)  
**Docs / install guides (human-readable):** https://mrmpanel.hostingandstuff.online  
**Source:** https://github.com/cRaZyEyEs1987/mrmpanel  
**0.4.26 fixes an important security issue — upgrade anything older now** (see [Upgrades](#upgrades)).  
**New in 0.4.34:** servers installed without mail no longer show mail links, columns, limits or the spam filter page.  
**New in 0.4.33:** a Generate button for site and mailbox passwords, mail DNS reminders that only appear when a record is really missing, and a backups table that fits smaller screens.  
**New in 0.4.32:** SFTP works for hosting users, with an SSH access page for adding keys, and PHP and WordPress sites now run as the account that owns them, so users can edit all their files.  
**New in 0.4.31:** restoring a backup or saving a site's variables no longer stops WordPress uploading and updating, and upgrading repairs sites already affected. **If you host WordPress, upgrade.** You can also add more than two nameservers.  
**New in 0.4.30:** a Nameservers page that updates every domain when you change names or IPs, and [secondary DNS](docs/dns.md#secondary-dns-optional) on a second server with one command.  
**New in 0.4.29:** DKIM keys are loaded into the mail server as soon as you enable them, and Enable HTTPS works on a brand-new name. **If you use mail, upgrade.**  
**New in 0.4.28:** [move from Virtualmin](docs/virtualmin-import.md) over SSH or by upload, with mail aliases and DNS records; Debian 12–13 support; and a WP Admin button for WordPress sites.  
**0.4.x highlights:** 2FA for hosting users; alerts for failed backups, certificates and full disks; version choices per stack; full backup system — scheduled backups with integrity verification, offsite SSH/FTP delivery, account-wide archives, and job history; cascade user deletion with ownership review; automatic DKIM/DMARC provisioning; redesigned DNS record editor; background-cached dashboard (5 s → 0.15 s page loads); brute-force login throttling; databases bound to localhost by default; zero known CVEs (pip-audit in CI)

**Videos:**

- [mrmpanel Explained — full feature tour](https://youtu.be/tbgI4mJIiEM)
- [Install walkthrough](https://youtu.be/5Ygnk5GsCw8)

Compare panels, VPS picks, and mail caveats on the public site:

- [Install on Ubuntu 24.04](https://mrmpanel.hostingandstuff.online/install/ubuntu-24-04/)
- [cPanel alternative](https://mrmpanel.hostingandstuff.online/compare/cpanel-alternative/)
- [CyberPanel vs mrmpanel](https://mrmpanel.hostingandstuff.online/compare/cyberpanel-vs-mrmpanel/)
- [Hestia vs mrmpanel](https://mrmpanel.hostingandstuff.online/compare/hestia-vs-mrmpanel/)
- [Cheap VPS for a WordPress panel](https://mrmpanel.hostingandstuff.online/compare/cheap-vps-wordpress-panel/)
- [Changelog](https://mrmpanel.hostingandstuff.online/changelog/) / [notes](https://mrmpanel.hostingandstuff.online/notes/)

## Requirements

- Fresh AlmaLinux / Rocky / RHEL 9–10, Ubuntu 24.04 or Debian 12–13
- Root access (`sudo` is fine — the installing account becomes the file operator)
- No conflicting web, mail, database, or Docker services already installed

## Install

On a **new** server:

```bash
sudo bash -c "$(curl -fsSL https://mrmpanel.hostingandstuff.online/install.sh)" -- --all
```

That bootstrap pulls `mrmpanel-latest.tar.gz` and runs the full installer
(hostname + admin password prompts). On Alma/Rocky/RHEL 10, if Docker needs a
kernel reboot, install resumes automatically after boot.

```bash
export MRMPANEL_MIRROR=https://mrmpanel.hostingandstuff.online
curl -fsSL "$MRMPANEL_MIRROR/install.sh" | sudo bash -s -- --web --mail --mariadb
```

### Feature switches

| Flag | Meaning |
|------|---------|
| `--all` | web + mail + mariadb + postgres + dns |
| `--web` | Traefik + site hosting (default on) |
| `--mail` | docker-mailserver (+ Roundcube webmail when web is also on) |
| `--mariadb` | shared MariaDB |
| `--postgres` | shared PostgreSQL |
| `--dns` | PowerDNS authoritative DNS (default on) |
| `--no-web` / `--no-mail` / `--no-dns` / … | disable a feature |
| `--hostname FQDN` | set server hostname |
| `--non-interactive` | no prompts (needs `--hostname` and `MRMPANEL_ADMIN_PASSWORD`) |

Features are stored in `/var/lib/mrmpanel/features.json`.

## Upgrades

Releases install straight from GitHub tags — the default is the newest
release. To pin an exact release for a reproducible box, set
`MRMPANEL_VERSION` (e.g. `0.3.12`) before running `install.sh`; use
`MRMPANEL_VERSION=main` for the development branch.

- **Before any `--force` upgrade:** `sudo mrmpanel-backup`
- **Upgrade:** re-run the installer with `--force` and the same feature flags:
  `curl -fsSL https://mrmpanel.hostingandstuff.online/install.sh | sudo bash -s -- --web --mail --mariadb --force`
- **Coming from before 0.4.25:** sites must use SMTP authentication to send
  mail; make a new backup (older ones cannot be restored from the panel); and
  change old secrets with
  `sudo /opt/mrmpanel/panel/.venv/bin/python /opt/mrmpanel/scripts/rotate-secrets.py --yes`
  (git webhook URLs change)
- **Rollback on the same server:** `sudo mrmpanel-restore /var/backups/mrmpanel/….tar.gz`,
  then re-run the installer pinned to the previous release
  (`MRMPANEL_VERSION=0.3.12 … --force`)
- Details: [Backup & restore](docs/backup-restore.md)

## What you get

- **Admin panel** on `:8080`, with HTTPS on the server hostname via Traefik;
  disable public `:8080` from the dashboard once SSL is trusted
- **Server overview** — PTR/RDNS and NS health, site + mail + infra
  (Traefik/DB/DNS/Fail2ban) Start/Stop/Kill with usage snapshots, host OS + mrmpanel
  update checks, and a warning when domains lack MX/SPF/DKIM/DMARC
- **CSRF** protection on panel forms and same-origin API POSTs
- **Updates** — apply host package updates or upgrade mrmpanel from the release
  mirror (backup first) from the admin dashboard
- **Hosting plans** — disk / domains / sites / mailboxes quotas (Infinite =
  unlimited); soft caps plus OS disk quota when usrquota is available
- **Backups** — scheduled (systemd timer) with integrity verification, retention,
  optional offsite delivery to SSH/FTP/rsync/S3 destinations, job history with
  per-run outcomes, verify, dashboard status; same-server restore for upgrades
- **File manager** — browse/edit/upload under `/home/<user>` (admin + owning user)
- **Site backups (users)** — create / download / restore / delete per-site and
  account-wide archives (files + linked DBs) under `/home/<user>/backups/`,
  with integrity verification and offsite delivery
- **Database UI** — Adminer at `https://<domain>/dbadmin/` opened from the panel's Databases page
- **Hosting users** with their own SSH/SFTP login (key or password, as the server allows) and `/home/<user>/…` layouts (users
  work inside their site folders; the top level of `domains`, `config` and
  `backups` is managed by the panel)
- **Domains** owned by accounts (including separately owned subdomains)
- **Sites** — WordPress (pick PHP 5.6–8.5 + compatible core, auto-install),
  Laravel (Composer create-project), PHP, Node, Python stacks, grouped by
  language with version choices; a daily check adds new releases
- **Scheduled tasks** — cron jobs per site, run inside the site container
- **Environment variables** — set per site from its settings page
- **Databases** — MariaDB / PostgreSQL, site-linked or standalone
- **Mail** — change mailbox passwords from the panel; mailboxes under `/home/<user>/<email>/maildir`; optional SMTP
  **smarthost** relay in Settings for reliable outbound
- **Webmail** — one shared Roundcube at `https://<domain>/webmail/` (passwordless **Open in webmail** from the Mail menu)
- **2FA** — optional TOTP for the admin and hosting users
- **Alerts** — dashboard warnings (and email with mail enabled) for failed
  backups, expiring certificates and full disks
- **Email security (users)** — per-domain SPF/DKIM/DMARC status and Enable missing
- **DNS** — PowerDNS zones with Domains-page record editor (mail MX/SPF/DKIM/DMARC,
  NS/SOA, and ns1/ns2 glue locked), MX/SPF/DKIM/DMARC helpers, public NS pointing
  check, Nameservers page with DNS debug for nameserver acceptance (any TLD; ZACR notes for `.za`)
- **SSL** — Let's Encrypt via Traefik; dashboard warnings + activate button
- **Operator ACL** — the sudo account that installed the panel can manage all
  `/home` files over SFTP without changing customer ownership

## After install

| Item | Location |
|------|----------|
| Panel | `http://<server-ip>:8080` (user `admin`) |
| Panel HTTPS | `https://<hostname>/` (when web + public DNS are ready) |
| Hosting users | same login URL → `/u/` |
| Data | `/var/lib/mrmpanel/` |
| App | `/opt/mrmpanel/` |
| Client homes | `/home/<user>/{domains,config,mail,plugins,logs}` |
| Webmail | `https://<managed-domain>/webmail/` |

Firewall ports opened for selected features: `8080`; web `80/443`; mail
`25/465/587/993`; DNS `53/tcp+udp`. MariaDB and Postgres are bound to
**localhost only** (sites reach them over the internal Docker network); remote
database access is opt-in — set `"db_public": true` in
`/var/lib/mrmpanel/features.json` (or `MRMPANEL_DB_PUBLIC=1` at install time)
and re-run the installer/upgrade to bind `0.0.0.0` and open `3306`/`5432`.

With DNS enabled, hostname `server.example.com` → nameservers
`ns1.example.com` / `ns2.example.com` (same IP by default). Set glue at the
registrar. A [secondary DNS server](docs/dns.md#secondary-dns-optional) can be added with
one command.

## Docs

- [Accounts, domains, sites, databases, and mail](docs/accounts-and-domains.md)
- [Plans and admin dashboard](docs/plans-and-dashboard.md)
- [First site](docs/first-site.md)
- [DNS & PTR](docs/dns.md)
- [SSL](docs/ssl.md)
- [Webmail](docs/webmail.md)
- [Backup & restore](docs/backup-restore.md)

## Publishing updates

```bash
bash scripts/publish-release.sh
```

Runs the tests, tags the release (`v<MRMPANEL_VERSION>`), pushes, and creates
the GitHub release notes automatically (needs the `gh` CLI authenticated once
via `gh auth login`; a GitHub Actions workflow also creates the release on any
tag push as a backstop). GitHub is the distribution source, so that is the
whole publish step.

On an installed server, re-run the install script with `--force` (and the same
features) to upgrade.

## Development

```bash
bash scripts/dev-panel.sh
```

## License

MIT
