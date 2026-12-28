#!/usr/bin/env python3
"""Smoke-test every available mrmpanel stack on temporary subdomains, then delete.

Run on a panel host as root (or with docker + data access):

  PYTHONPATH=/opt/mrmpanel/panel \\
  /opt/mrmpanel/panel/.venv/bin/python /opt/mrmpanel/scripts/smoke-stacks.py \\
    --user sandy --base example.com

Requires the base domain to already exist for that hosting user.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import traceback
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, os.environ.get("MRMPANEL_PANEL", "/opt/mrmpanel/panel"))
os.environ.setdefault("MRMPANEL_DATA", "/var/lib/mrmpanel")
os.environ.setdefault("MRMPANEL_STACKS", "/opt/mrmpanel/stacks")
os.environ.setdefault("MRMPANEL_ASSETS", "/opt/mrmpanel/assets")
os.environ.setdefault("MRMPANEL_FEATURES", "/var/lib/mrmpanel/features.json")

from app.services import databases, sites, stacks  # noqa: E402


STACK_HOST = {
    "static-nginx": "stk-static",
    "php-apache": "stk-phpap",
    "php-nginx-fpm": "stk-phpngx",
    "php-apache-mysql": "stk-phpapm",
    "wordpress": "stk-wp",
    "laravel": "stk-lar",
    "node-express": "stk-exp",
    "node-next": "stk-next",
    "python-flask": "stk-flask",
    "python-fastapi": "stk-fast",
    "python-django": "stk-dj",
}


def http_probe(host: str, timeout: float = 8.0) -> tuple[int | None, str]:
    req = urllib.request.Request(
        "http://127.0.0.1/",
        headers={"Host": host},
        method="GET",
    )

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
            return None

    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(2000).decode("utf-8", errors="replace")
            return resp.getcode(), body
    except urllib.error.HTTPError as e:
        body = e.read(2000).decode("utf-8", errors="replace") if e.fp else ""
        return e.code, body
    except Exception as exc:
        return None, str(exc)


def wait_ok(host: str, *, expect_substr: str | None, seconds: int = 180) -> tuple[bool, str]:
    deadline = time.time() + seconds
    last = "no response"
    while time.time() < deadline:
        code, body = http_probe(host)
        last = f"HTTP {code}: {body[:200]!r}"
        if code == 200 and (expect_substr is None or expect_substr.lower() in body.lower()):
            return True, last
        if code and code < 500 and expect_substr and expect_substr.lower() in body.lower():
            return True, last
        time.sleep(3)
    return False, last


def progress(msg: str, pct: int | None = None) -> None:
    stamp = time.strftime("%H:%M:%S")
    extra = f" {pct}%" if pct is not None else ""
    print(f"  [{stamp}]{extra} {msg}", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--user", required=True, help="Hosting username")
    ap.add_argument("--base", required=True, help="Base domain already managed for the user")
    ap.add_argument("--json-out", default="/tmp/mrmpanel-stack-smoke.json")
    args = ap.parse_args()

    user = args.user
    base = args.base.strip().lower()
    results: list[dict] = []

    for stack in stacks.list_stacks(available_only=True):
        sid = str(stack["id"])
        label = STACK_HOST.get(sid, f"stk-{sid[:8]}")
        host = f"{label}.{base}"
        versions = stacks.stack_versions(stack)
        version = stacks.default_version(stack) if versions else None
        app_version = "6.8" if sid == "wordpress" else None
        if sid == "wordpress":
            version = version or "8.3"

        expect = {
            "static-nginx": "Site ready",
            "php-apache": "PHP Version",
            "php-nginx-fpm": "PHP ",
            "php-apache-mysql": "PHP ",
            "wordpress": "WordPress",
            "laravel": "Laravel",
            "node-express": "Express site ready",
            "node-next": "Next.js site ready",
            "python-flask": "Flask",
            "python-fastapi": "FastAPI",
            "python-django": "Django",
        }.get(sid)

        print(f"\n=== {sid} → http://{host}/ (version={version} app={app_version}) ===", flush=True)
        site_id = f"{user}__{host}"
        row = {"stack": sid, "host": host, "version": version, "ok": False, "detail": ""}
        try:
            if sites.get_site(site_id):
                progress(f"Removing leftover {site_id}")
                sites.delete_site(site_id, delete_db=True)

            db_info = None
            if stack.get("requires"):
                engine = databases.pick_engine_for_stack(stack, None)
                if not engine:
                    raise RuntimeError(f"No DB engine for {sid}")
                progress(f"Creating {engine} database…")
                db_info = databases.create_database(engine, prefix=f"stk{sid[:4]}")

            app_opts = {}
            if sid == "wordpress":
                app_opts = {
                    "wp_admin_user": "admin",
                    "wp_admin_password": "StackTestPass123!",
                    "wp_title": f"Stack test {sid}",
                    "wp_admin_email": f"admin@{host}",
                }
            if sid == "laravel":
                app_opts = {"app_name": f"StackTest{sid}"}

            meta = sites.deploy_site(
                user,
                host,
                sid,
                db_info=db_info,
                version=version,
                progress=progress,
                app_opts=app_opts or None,
                app_version=app_version,
            )
            wait_secs = 420 if sid in {"laravel", "node-next", "wordpress"} else 180
            ok, detail = wait_ok(host, expect_substr=expect, seconds=wait_secs)
            row["ok"] = ok
            row["detail"] = detail
            row["container"] = meta.get("container")
            print(f"  RESULT {'PASS' if ok else 'FAIL'}: {detail}", flush=True)
        except Exception as exc:
            row["ok"] = False
            row["detail"] = f"{type(exc).__name__}: {exc}"
            print(f"  RESULT FAIL: {row['detail']}", flush=True)
            traceback.print_exc()
        finally:
            try:
                if sites.get_site(site_id):
                    progress(f"Cleanup {site_id}")
                    sites.delete_site(site_id, delete_db=True)
            except Exception as cleanup_exc:
                print(f"  cleanup error: {cleanup_exc}", flush=True)
        results.append(row)

    print("\n========== SUMMARY ==========")
    passed = sum(1 for r in results if r["ok"])
    for r in results:
        mark = "PASS" if r["ok"] else "FAIL"
        print(f"  {mark:4}  {r['stack']:16}  {r['host']}  — {r['detail'][:100]}")
    print(f"\n{passed}/{len(results)} passed")
    out = Path(args.json_out)
    out.write_text(json.dumps(results, indent=2) + "\n")
    print(f"Wrote {out}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
