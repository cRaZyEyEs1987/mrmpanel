# Importing from Virtualmin

## From the panel

**Connect to the old server.** Open **Import** and press **Copy command**. On
the Virtualmin server click the **Webmin** tab, then **Tools → Terminal** (the
prompt must start with `root@`; the Terminal under the Virtualmin tab signs in as
the website's user and will not work). Paste the command and press Enter. Back in
mrmpanel, enter the old server's address and press **Connect**. Pick a domain, enter a password for the new user and press
**Move here**. The key gives this panel root access to the old server, so remove
it when you have finished.

**Or upload a backup.** In Virtualmin, back up the domain with all features, one
file per server, then upload the `.tar.gz` on the **Import** page and press
**Import**.

## From the command line

    sudo /opt/mrmpanel/panel/.venv/bin/python \
      /opt/mrmpanel/scripts/import-virtualmin.py FILE --check

Drop `--check` to import, and add `--dns` to copy DNS records.

**Brought over:** `public_html`, MariaDB databases, mailboxes (with their
passwords), their mail and mail aliases. `wp-config.php` and `.env` are pointed
at the new database. For other apps the report says which file to edit.

**DNS records (optional):** records are copied into the panel's DNS with the old
server's IP address changed to the new one. DKIM keys are not copied, as the new
server signs with its own. If the panel does not run your DNS, the report lists
the records to add at your provider.

**Not brought over:** certificates, cron jobs, PHP settings, PostgreSQL
databases, and files outside `public_html`. Sub-servers are separate backup
files; upload each one.

**Which site type you get**

| In the backup | Type |
|---|---|
| WordPress | WordPress (Apache) |
| From an nginx server: PHP / no PHP | PHP on nginx / static |
| From Apache, with `.htaccess` | PHP (Apache + MySQL) |
| From Apache, PHP with a database | PHP on nginx |
| From Apache, PHP only | PHP (Apache) |
| Anything else | Static |

Custom nginx rules are not copied. They are inside the backup in
`.backup/<domain>_virtualmin-nginx`; check it for redirects and blocked folders.
Node.js and Python apps are not recognised.

Delete the backup from the imports folder when you are done: it holds password
hashes, and Virtualmin may include plain-text mail passwords.
