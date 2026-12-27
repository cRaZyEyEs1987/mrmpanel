"""Find newly released runtime and app versions for the stack picker.

Run daily by ``mrmpanel-versions.timer``. Results are written to
``<data>/stack_versions.json`` and merged over ``stacks/*.yml``. It only adds
choices for new deployments: existing sites are never changed or restarted,
and nothing listed in the YAML is removed.
"""

from __future__ import annotations

import copy
import json
import os
import re
from datetime import date
from pathlib import Path
from typing import Any

from ..config import get_settings

# Upstream values end up in image tags, package.json and composer arguments.
_VERSION_RE = re.compile(r"^\d{1,3}(?:\.\d{1,4}){0,2}$")
_RUNTIMES = {"php": "php", "wordpress": "php", "node": "nodejs", "python": "python"}


def overlay_path() -> Path:
    return get_settings().data_dir / "stack_versions.json"


def _key(version: str) -> tuple[int, ...]:
    return tuple(int(p) for p in version.split("."))


def _valid(value: Any) -> str | None:
    text = str(value or "").strip().lstrip("v")
    return text if _VERSION_RE.match(text) else None


def load_overlay() -> dict[str, Any]:
    try:
        data = json.loads(overlay_path().read_text())
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def apply_overlay(stack: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    """Merge the refreshed versions for one stack over its YAML definition."""
    extra = overlay.get(str(stack.get("id"))) or {}
    if not extra:
        return stack
    out = copy.deepcopy(stack)
    versions = [str(v) for v in out.get("versions") or []]
    new = [v for v in extra.get("versions") or [] if _valid(v) and v not in versions]
    if versions and new:
        descending = _key(versions[0]) > _key(versions[-1])
        out["versions"] = sorted(versions + new, key=_key, reverse=descending)
    apps = {str(a["id"]): a for a in out.get("app_versions") or []}
    for app in extra.get("app_versions") or []:
        app_id = _valid(app.get("id"))
        if not app_id:
            continue
        entry = apps.setdefault(app_id, {"id": app_id, "php": []})
        entry["php"] = list(entry.get("php") or []) + [
            v for v in app.get("php") or [] if _valid(v) and v not in (entry.get("php") or [])
        ]
        for name in ("next", "react"):
            if app.get(name):
                entry[name] = app[name]
    if apps:
        out["app_versions"] = sorted(apps.values(), key=lambda a: _key(str(a["id"])), reverse=True)
    default = _valid(extra.get("default_app_version"))
    if default and default in apps and str(out.get("default_version")) in apps[default]["php"]:
        out["default_app_version"] = default
    return out


def _get_json(url: str) -> Any:
    import httpx

    res = httpx.get(url, timeout=30, follow_redirects=True, headers={"User-Agent": "mrmpanel"})
    res.raise_for_status()
    return res.json()


def _image_exists(image: str) -> bool:
    import httpx

    repo, _, tag = image.partition(":")
    if "/" not in repo:
        repo = f"library/{repo}"
    res = httpx.get(
        f"https://hub.docker.com/v2/repositories/{repo}/tags/{tag}",
        timeout=30, headers={"User-Agent": "mrmpanel"},
    )
    return res.status_code == 200


def _released_runtimes(product: str) -> list[str]:
    """Supported releases, newest first. Node only counts once it is LTS."""
    today = date.today().isoformat()
    out = []
    for row in _get_json(f"https://endoflife.date/api/{product}.json"):
        cycle = _valid(row.get("cycle"))
        eol, lts = row.get("eol"), row.get("lts")
        if not cycle or str(row.get("releaseDate") or "9999") > today:
            continue
        if eol is True or (isinstance(eol, str) and eol <= today):
            continue
        if product == "nodejs" and not (lts is True or (isinstance(lts, str) and lts <= today)):
            continue
        out.append(cycle)
    return sorted(out, key=_key, reverse=True)


def _new_runtimes(stack: dict[str, Any], released: list[str]) -> list[str]:
    """Releases newer than anything the stack lists whose image is published."""
    current = [str(v) for v in stack.get("versions") or []]
    newest = max(current, key=_key)
    return [
        v for v in released
        if _key(v) > _key(newest) and _image_exists(str(stack["image"]).replace("{version}", v))
    ]


def _runtimes_from(versions: list[str], minimum: str) -> list[str]:
    return [v for v in versions if _key(v)[: len(_key(minimum))] >= _key(minimum)]


def _wordpress_apps(versions: list[str]) -> list[dict[str, Any]]:
    offers = _get_json("https://api.wordpress.org/core/version-check/1.7/").get("offers") or []
    found: dict[str, dict[str, Any]] = {}
    for offer in offers:
        full, minimum = _valid(offer.get("version")), _valid(offer.get("php_version"))
        if not full or not minimum:
            continue
        app_id = ".".join(full.split(".")[:2])
        found.setdefault(app_id, {"id": app_id, "php": _runtimes_from(versions, minimum)})
    return list(found.values())


def _laravel_apps(versions: list[str]) -> list[dict[str, Any]]:
    rows = _get_json("https://repo.packagist.org/p2/laravel/laravel.json")["packages"]["laravel/laravel"]
    found: dict[str, dict[str, Any]] = {}
    require: dict[str, Any] = {}
    for row in rows:  # packagist sends only the keys that differ from the row above
        if "require" in row:
            require = row["require"] if isinstance(row["require"], dict) else {}
        full = _valid(row.get("version"))
        match = re.match(r"^\^(\d+\.\d+)", str(require.get("php") or ""))
        if full and match:
            major = full.split(".")[0]
            found.setdefault(major, {"id": major, "php": _runtimes_from(versions, match.group(1))})
    return list(found.values())


def _next_apps(stack: dict[str, Any], versions: list[str]) -> list[dict[str, Any]]:
    """Latest patch of each listed Next.js major, plus any newer major."""
    meta = _get_json("https://registry.npmjs.org/next")
    latest: dict[str, str] = {}
    for full in meta.get("versions") or {}:
        if re.match(r"^\d+\.\d+\.\d+$", full):
            major = full.split(".")[0]
            if major not in latest or _key(full) > _key(latest[major]):
                latest[major] = full
    listed = [str(a["id"]) for a in stack.get("app_versions") or []]
    top = max(listed, key=_key)
    stable = str((meta.get("dist-tags") or {}).get("latest") or "0").split(".")[0]
    found = []
    for major, full in latest.items():
        if major in listed:
            found.append({"id": major, "php": [], "next": full})
        elif int(top) < int(major) <= int(stable):
            need = re.search(r"(\d+)", str((meta["versions"][full].get("engines") or {}).get("node") or ""))
            if need:
                found.append({"id": major, "php": _runtimes_from(versions, need.group(1)),
                              "next": full, "react": "^19.0.0"})
    return found


def refresh(stacks: list[dict[str, Any]]) -> tuple[dict[str, Any], list[str]]:
    """Check upstream for every stack; keep earlier results when a source fails."""
    old = load_overlay()
    overlay: dict[str, Any] = {}
    errors: list[str] = []
    released: dict[str, list[str]] = {}
    for base in stacks:
        stack_id, family = str(base.get("id")), str(base.get("family"))
        if family not in _RUNTIMES or not base.get("versions"):
            continue
        stack = apply_overlay(base, old)
        entry = copy.deepcopy(old.get(stack_id) or {})
        try:
            product = _RUNTIMES[family]
            if product not in released:
                released[product] = _released_runtimes(product)
            added = _new_runtimes(stack, released[product])
            entry["versions"] = sorted(set(entry.get("versions") or []) | set(added), key=_key)
            versions = [str(v) for v in stack["versions"]] + added
            apps: list[dict[str, Any]] = []
            if stack_id == "wordpress":
                apps = _wordpress_apps(versions)
            elif stack_id == "laravel":
                apps = _laravel_apps(versions)
            elif stack_id == "node-next":
                apps = _next_apps(stack, versions)
            known = {str(a["id"]) for a in stack.get("app_versions") or []}
            if known:
                top = max(known, key=_key)
                # Releases already listed keep their tested runtimes (only patch
                # pins move), and nothing older than the newest one is added.
                apps = [
                    {**a, "php": []} if a["id"] in known else a
                    for a in apps if a["id"] in known or _key(a["id"]) > _key(top)
                ]
                if added:  # only the newest release is offered a new runtime
                    newest = max([top, *(a["id"] for a in apps)], key=_key)
                    apps.append({"id": newest, "php": added})
                merged = {a["id"]: a for a in entry.get("app_versions") or []}
                for app in apps:
                    if not app["php"] and app["id"] not in known:
                        continue  # no runtime on this panel can run it
                    have = merged.get(app["id"], {})
                    php = sorted(set(have.get("php") or []) | set(app["php"]), key=_key)
                    merged[app["id"]] = {**have, **app, "php": php}
                entry["app_versions"] = list(merged.values())
                fresh = [a["id"] for a in apps if _key(a["id"]) > _key(top)]
                if fresh:
                    entry["default_app_version"] = max(fresh, key=_key)
        except Exception as exc:  # noqa: BLE001 - one bad source must not stop the rest
            errors.append(f"{stack_id}: {exc}")
        if any(entry.values()):
            overlay[stack_id] = entry
    return overlay, errors


def main() -> int:
    from . import stacks

    overlay, errors = refresh(stacks.list_stacks(available_only=False, refreshed=False))
    path = overlay_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(overlay, indent=2))
    os.replace(tmp, path)
    for stack_id, entry in overlay.items():
        print(f"{stack_id}: {json.dumps(entry)}")
    for error in errors:
        print(f"could not check {error}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
