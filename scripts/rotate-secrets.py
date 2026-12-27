#!/usr/bin/env python3
"""Change every site database password and git deploy secret.

Older versions left these readable on the server, so change them once after
upgrading. wp-config.php and Laravel .env are updated and containers are
recreated. Webhook URLs change: copy the new ones into your git host.

    sudo /opt/mrmpanel/panel/.venv/bin/python /opt/mrmpanel/scripts/rotate-secrets.py --yes
"""

import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "panel"))

from app.services import databases, git_deploy, safefs, sites  # noqa: E402


def set_password(db: dict, password: str) -> None:
    user = databases._safe_ident(str(db["db_user"]))
    if db["engine"] == "mariadb":
        databases._run_mariadb(f"ALTER USER '{user}'@'%' IDENTIFIED BY '{password}';")
    else:
        databases._run_postgres(f"ALTER USER {user} WITH PASSWORD '{password}';")


def rotate(site: dict) -> None:
    db = site.get("db") or {}
    old = str(db.get("db_password") or "")
    if old and db.get("db_user"):
        new = secrets.token_urlsafe(18)
        set_password(db, new)
        db["db_password"] = new
        root = sites.site_files_directory(site)
        for name in ("wp-config.php", ".env"):
            if root and safefs.is_file(root / name):
                text = safefs.read_text(root / name)
                if old in text:
                    safefs.write_text(root / name, text.replace(old, new))
    if site.get("deploy_secret"):
        site["deploy_secret"] = git_deploy.generate_deploy_secret()
    sites._save_site(site)
    if site.get("version") is not None:
        sites.change_site_version(site["id"], str(site["version"]))


def main() -> int:
    if "--yes" not in sys.argv:
        print(__doc__)
        return 2
    failed = 0
    for site in sites.list_sites():
        try:
            rotate(site)
            print(f"ok      {site['domain']}")
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print(f"FAILED  {site.get('domain')}: {exc}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
