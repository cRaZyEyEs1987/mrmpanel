from __future__ import annotations

from datetime import date
from typing import Any

import yaml

from ..config import get_settings, load_features
from . import version_refresh


def list_stacks(available_only: bool = True, refreshed: bool = True) -> list[dict[str, Any]]:
    features = load_features()
    stacks_dir = get_settings().stacks_dir
    results: list[dict[str, Any]] = []
    if not stacks_dir.exists():
        return results
    overlay = version_refresh.load_overlay() if refreshed else {}
    for path in sorted(stacks_dir.glob("*.yml")):
        data = yaml.safe_load(path.read_text()) or {}
        data["_path"] = str(path)
        data = version_refresh.apply_overlay(data, overlay)
        requires = data.get("requires") or []
        if available_only:
            ok = True
            for req in requires:
                if req == "mariadb" and not features.get("mariadb"):
                    ok = False
                if req == "postgres" and not features.get("postgres"):
                    ok = False
            if not ok:
                continue
        results.append(data)
    return results


# Picker order and wording. Stack ids are unchanged so existing sites keep working.
FAMILIES = (
    ("wordpress", "WordPress", "CMS with automatic database and admin setup", ("wordpress",)),
    ("php", "PHP", "Plain PHP (nginx or Apache) or Laravel", ("php-nginx-fpm", "php-apache", "php-apache-mysql", "laravel")),
    ("node", "Node.js", "Express or Next.js", ("node-express", "node-next")),
    ("python", "Python", "Django, FastAPI or Flask", ("python-django", "python-fastapi", "python-flask")),
    ("static", "Static", "HTML, CSS and JavaScript files", ("static-nginx",)),
)


def stack_families(stack_list: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group stacks for the picker; unknown families are listed after the known ones."""
    groups: dict[str, list[dict[str, Any]]] = {}
    for stack in stack_list:
        groups.setdefault(str(stack.get("family") or stack.get("id")), []).append(stack)
    out = []
    for fid, name, description, order in FAMILIES:
        members = groups.pop(fid, None)
        if members:
            members.sort(key=lambda s: order.index(s["id"]) if s["id"] in order else len(order))
            out.append({"id": fid, "name": name, "description": description, "stacks": members})
    for fid, members in groups.items():
        out.append({"id": fid, "name": members[0].get("name") or fid,
                    "description": members[0].get("description") or "", "stacks": members})
    return out


def get_stack(stack_id: str) -> dict[str, Any] | None:
    for s in list_stacks(available_only=False):
        if s.get("id") == stack_id:
            return s
    return None


def stack_available(stack: dict[str, Any]) -> bool:
    features = load_features()
    for req in stack.get("requires") or []:
        if not features.get(req):
            return False
    return True


# Upstream end-of-support dates. Still offered, but labelled.
_EOL = {
    "php": {"7.0": "2019-01-10", "7.1": "2019-12-01", "7.2": "2020-11-30", "7.3": "2021-12-06",
            "7.4": "2022-11-28", "8.0": "2023-11-26", "8.1": "2025-12-31", "8.2": "2026-12-31"},
    "node": {"16": "2023-09-11", "18": "2025-04-30", "20": "2026-04-30"},
    "python": {"3.8": "2024-10-07", "3.9": "2025-10-31", "3.10": "2026-10-31"},
    "next": {"13": "2024-12-21", "14": "2025-10-26"},
}


def eol_versions(stack: dict[str, Any]) -> dict[str, list[str]]:
    """Runtime and app versions of a stack that no longer get security fixes."""
    today = date.today().isoformat()
    image = str(stack.get("image") or "")
    runtime = "node" if image.startswith("node:") else "python" if image.startswith("python:") else (
        "php" if "php" in image else ""
    )
    app = "next" if stack.get("id") == "node-next" else ""
    return {
        key: [v for v, when in _EOL.get(family, {}).items() if when < today]
        for key, family in (("runtime", runtime), ("app", app))
    }


def stack_versions(stack: dict[str, Any]) -> list[str]:
    versions = stack.get("versions") or []
    return [str(v) for v in versions]


def default_version(stack: dict[str, Any]) -> str | None:
    if stack.get("default_version") is not None:
        return str(stack["default_version"])
    versions = stack_versions(stack)
    return versions[-1] if versions else None


def stack_app_versions(stack: dict[str, Any]) -> list[dict[str, Any]]:
    """Normalize app_versions entries to ``{id, php: [...], ...}``.

    The ``php`` list is the compatible *runtime* versions (PHP for WordPress,
    Node for Next.js). Entries may also use ``node`` or ``runtime`` as aliases.
    Extra keys (e.g. ``next``, ``react``) are preserved for starter templating.
    """
    raw = stack.get("app_versions") or []
    out: list[dict[str, Any]] = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        app_id = str(entry.get("id") or "").strip()
        if not app_id:
            continue
        runtimes = entry.get("php")
        if runtimes is None:
            runtimes = entry.get("node")
        if runtimes is None:
            runtimes = entry.get("runtime")
        php = [str(p) for p in (runtimes or [])]
        normalized = {"id": app_id, "php": php}
        for key, value in entry.items():
            if key in {"id", "php", "node", "runtime"}:
                continue
            normalized[key] = value
        out.append(normalized)
    return out


def app_version_entry(stack: dict[str, Any], app_id: str | None) -> dict[str, Any] | None:
    if not app_id:
        return None
    for entry in stack_app_versions(stack):
        if entry["id"] == str(app_id):
            return entry
    return None


def starter_substitutions(
    stack: dict[str, Any],
    *,
    version: str | None = None,
    app_version: str | None = None,
    domain: str | None = None,
) -> dict[str, str]:
    """Build ``{placeholder: value}`` map for starter file content."""
    host = str(domain or "").strip().lower().rstrip(".")
    subs: dict[str, str] = {
        "version": str(version or default_version(stack) or ""),
        "app": str(app_version or default_app_version(stack) or ""),
        "domain": host or "example.com",
    }
    entry = app_version_entry(stack, app_version or default_app_version(stack))
    if entry:
        if entry.get("next"):
            subs["next"] = str(entry["next"])
        if entry.get("react"):
            subs["react"] = str(entry["react"])
        # Default {app} to the npm next pin when present
        if entry.get("next") and not subs.get("app"):
            subs["app"] = str(entry["next"])
        elif entry.get("next"):
            subs.setdefault("next", str(entry["next"]))
    # Sensible fallbacks so templates never leave bare placeholders
    subs.setdefault("next", "15.5.31")
    subs.setdefault("react", "^19.0.0")
    return subs


def default_app_version(stack: dict[str, Any]) -> str | None:
    if stack.get("default_app_version") is not None:
        return str(stack["default_app_version"])
    apps = stack_app_versions(stack)
    return apps[0]["id"] if apps else None


def app_versions_for_php(stack: dict[str, Any], php: str) -> list[str]:
    """Return app version ids that list ``php`` as supported."""
    php = str(php)
    return [a["id"] for a in stack_app_versions(stack) if php in a["php"]]


def app_versions_matrix(stack: dict[str, Any]) -> dict[str, list[str]]:
    """Map app id → allowed PHP versions (for UI data attributes)."""
    return {a["id"]: list(a["php"]) for a in stack_app_versions(stack)}


def validate_app_version(
    stack: dict[str, Any], php: str | None, app: str | None
) -> str | None:
    """Validate or default app version for stacks that define ``app_versions``.

    Returns the chosen app id, or None when the stack has no app versions.
    """
    apps = stack_app_versions(stack)
    if not apps:
        return None
    chosen_php = str(php or default_version(stack) or "")
    if not chosen_php:
        raise ValueError(f"Stack {stack.get('id')} requires a runtime version")
    allowed = app_versions_for_php(stack, chosen_php)
    if not allowed:
        raise ValueError(
            f"No app versions support PHP {chosen_php} for stack {stack.get('id')}"
        )
    chosen = (app or "").strip()
    if not chosen:
        def_app = default_app_version(stack)
        if def_app and def_app in allowed:
            chosen = def_app
        else:
            chosen = allowed[0]
    if chosen not in {a["id"] for a in apps}:
        raise ValueError(
            f"App version {chosen!r} is not allowed for stack {stack.get('id')} "
            f"(allowed: {', '.join(a['id'] for a in apps)})"
        )
    if chosen not in allowed:
        raise ValueError(
            f"App version {chosen!r} does not support PHP {chosen_php} "
            f"(supported: {', '.join(allowed)})"
        )
    return chosen


def resolve_image(
    stack: dict[str, Any],
    version: str | None = None,
    app_version: str | None = None,
) -> str:
    """Resolve stack image template with runtime and optional app version.

    Fixed-image stacks (no ``versions``) ignore ``version`` and return ``image`` as-is.
    Versioned stacks require a version from ``versions`` (or the stack default).
    Templates with ``{app}`` also require a validated app version.
    """
    image = str(stack.get("image") or "")
    versions = stack_versions(stack)
    if not versions:
        return image

    chosen = version or default_version(stack)
    if not chosen:
        raise ValueError(f"Stack {stack.get('id')} requires a runtime version")
    chosen = str(chosen)
    if chosen not in versions:
        raise ValueError(
            f"Version {chosen!r} is not allowed for stack {stack.get('id')} "
            f"(allowed: {', '.join(versions)})"
        )

    needs_app = "{app}" in image or bool(stack_app_versions(stack))
    if needs_app and "{app}" in image:
        app = validate_app_version(stack, chosen, app_version)
        if not app:
            raise ValueError(f"Stack {stack.get('id')} requires an app version")
        image = image.replace("{app}", app)

    if "{version}" not in image:
        return image
    return image.replace("{version}", chosen)
