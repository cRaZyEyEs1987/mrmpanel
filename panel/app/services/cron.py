"""Scheduled tasks that run inside a site's own container.

A systemd timer calls this every minute. Each due task gets its own unit, so a
task that is still running is never started twice.
"""

from __future__ import annotations

import json
import secrets
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

from ..config import get_settings
from . import sites

MAX_JOBS = 10
TIMEOUT = 300
_RANGES = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 7))


def _field(text: str, low: int, high: int) -> set[int]:
    values: set[int] = set()
    for part in text.split(","):
        span, _, step = part.partition("/")
        if span == "*":
            start, end = low, high
        else:
            first, dash, last = span.partition("-")
            start = int(first)
            end = int(last) if dash else (high if step else start)
        every = int(step) if step else 1
        if not (low <= start <= end <= high) or every < 1:
            raise ValueError("out of range")
        values.update(range(start, end + 1, every))
    return values


def parse_schedule(schedule: str) -> list[set[int]]:
    fields = schedule.split()
    try:
        if len(fields) != 5:
            raise ValueError("need five fields")
        return [_field(f, *limits) for f, limits in zip(fields, _RANGES, strict=True)]
    except ValueError as exc:
        raise ValueError("Schedule must be five cron fields, like */5 * * * *") from exc


def is_due(schedule: str, now: datetime) -> bool:
    minute, hour, day, month, weekday = parse_schedule(schedule)
    today = now.isoweekday() % 7
    day_ok = now.day in day
    week_ok = today in weekday or (today == 0 and 7 in weekday)
    fields = schedule.split()
    # Cron rule: with both day fields restricted, either one is enough.
    if not fields[2].startswith("*") and not fields[4].startswith("*"):
        dates = day_ok or week_ok
    else:
        dates = day_ok and week_ok
    return now.minute in minute and now.hour in hour and now.month in month and dates


def _result_path(site_id: str, job_id: str) -> Path:
    return get_settings().data_dir / "cron" / f"{site_id}__{job_id}.json"


def list_jobs(site: dict[str, Any]) -> list[dict[str, Any]]:
    jobs = []
    for job in site.get("cron") or []:
        try:
            result = json.loads(_result_path(site["id"], job["id"]).read_text())
        except (OSError, ValueError):
            result = {}
        jobs.append({**job, **result})
    return jobs


def add_job(site_id: str, schedule: str, command: str) -> None:
    schedule, command = " ".join(schedule.split()), command.strip()
    parse_schedule(schedule)
    if not command or len(command) > 500 or "\n" in command or "\x00" in command:
        raise ValueError("Enter a command of at most 500 characters on one line")
    jobs = list((sites.get_site(site_id) or {}).get("cron") or [])
    if len(jobs) >= MAX_JOBS:
        raise ValueError(f"At most {MAX_JOBS} scheduled tasks per site")
    jobs.append({"id": secrets.token_hex(4), "schedule": schedule, "command": command})
    sites.update_site_meta(site_id, cron=jobs)


def delete_job(site_id: str, job_id: str) -> None:
    jobs = (sites.get_site(site_id) or {}).get("cron") or []
    if job_id not in [j["id"] for j in jobs]:
        raise ValueError("Task not found")
    sites.update_site_meta(site_id, cron=[j for j in jobs if j["id"] != job_id])
    _result_path(site_id, job_id).unlink(missing_ok=True)


def exec_command(site: dict[str, Any], command: str) -> list[str]:
    """The same account the site's web server uses, where the image has one."""
    stack = str(site.get("stack") or "")
    user = {"wordpress": "www-data", "laravel": "application",
            "php-apache": "application", "php-nginx-fpm": "application",
            "php-apache-mysql": "application"}.get(stack)
    as_user = ["-u", user] if user else []
    return ["docker", "exec", *as_user, str(site["container"]),
            "timeout", str(TIMEOUT), "sh", "-c", command]


def run_job(site_id: str, job_id: str) -> None:
    site = sites.get_site(site_id) or {}
    job = next((j for j in site.get("cron") or [] if j["id"] == job_id), None)
    if not job:
        return
    started = datetime.now().strftime("%Y-%m-%d %H:%M")
    try:
        done = subprocess.run(
            exec_command(site, job["command"]), capture_output=True, text=True,
            errors="replace", timeout=TIMEOUT + 30,
        )
        status = "ok" if done.returncode == 0 else f"failed ({done.returncode})"
        output = (done.stdout + done.stderr)[-2000:]
    except subprocess.TimeoutExpired:
        status, output = "timed out", ""
    path = _result_path(site_id, job_id)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(json.dumps({"last_run": started, "status": status, "output": output}))


def dispatch(now: datetime | None = None) -> None:
    now = now or datetime.now()
    for site in sites.list_sites():
        for job in site.get("cron") or []:
            try:
                if not is_due(job["schedule"], now):
                    continue
            except ValueError:
                continue
            subprocess.run(
                ["systemd-run", "--collect", "--quiet",
                 f"--unit=mrmpanel-cron-{job['id']}",
                 f"--working-directory={Path(__file__).resolve().parents[2]}",
                 "--property=EnvironmentFile=-/etc/mrmpanel/panel.env",
                 f"--setenv=MRMPANEL_DATA={get_settings().data_dir}",
                 sys.executable, "-m", "app.services.cron", site["id"], job["id"]],
                capture_output=True,
            )


if __name__ == "__main__":
    if len(sys.argv) == 3:
        run_job(sys.argv[1], sys.argv[2])
    else:
        dispatch()
