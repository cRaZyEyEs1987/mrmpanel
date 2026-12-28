# Importing from Virtualmin

1. In Virtualmin, back up the domain with all features, one file per server.
2. Copy `<domain>.tar.gz` into `/var/lib/mrmpanel/imports` on the mrmpanel server.
3. Open **Import** in the panel, enter a password for the new user and press
   **Import**. Or from the command line:

       sudo /opt/mrmpanel/panel/.venv/bin/python \
         /opt/mrmpanel/scripts/import-virtualmin.py FILE --check

   Drop `--check` to import.

**Brought over:** `public_html`, MariaDB databases, mailboxes (with their
passwords) and their mail. `wp-config.php` and `.env` are pointed at the new
database. For other apps the report says which file to edit.

**Not brought over:** DNS records, certificates, cron jobs, mail aliases, PHP
settings, PostgreSQL databases, and files outside `public_html`. Sub-servers are
separate backup files; import each one.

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
