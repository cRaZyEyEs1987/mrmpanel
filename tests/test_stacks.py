"""Stack grouping and version choices."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "panel"))


def _load(monkeypatch):
    from app import config

    monkeypatch.setenv("MRMPANEL_STACKS", str(ROOT / "stacks"))
    config.get_settings.cache_clear()
    from app.services import stacks

    return stacks, stacks.list_stacks(available_only=False)


def test_every_stack_is_in_one_family(monkeypatch):
    stacks, all_stacks = _load(monkeypatch)
    families = stacks.stack_families(all_stacks)
    assert [f["id"] for f in families] == ["wordpress", "php", "node", "python", "static"]
    assert sorted(s["id"] for f in families for s in f["stacks"]) == sorted(s["id"] for s in all_stacks)


def test_each_default_is_a_valid_combination(monkeypatch):
    stacks, all_stacks = _load(monkeypatch)
    for stack in all_stacks:
        for version in stacks.stack_versions(stack) or [None]:
            app = stacks.validate_app_version(stack, version, None) if version else None
            assert stacks.resolve_image(stack, version, app_version=app)


def test_refresh_adds_only_newer_valid_versions(monkeypatch, tmp_path):
    monkeypatch.setenv("MRMPANEL_DATA", str(tmp_path))
    stacks, _ = _load(monkeypatch)
    from app.services import version_refresh as vr

    feeds = {
        "endoflife": [{"cycle": "8.9", "releaseDate": "2000-01-01", "eol": "2999-01-01"},
                      {"cycle": "9.9; rm -rf /", "releaseDate": "2000-01-01", "eol": False}],
        "wordpress": {"offers": [{"version": "99.1.2", "php_version": "8.0"},
                                 {"version": "1.0", "php_version": "5.6"}]},
    }
    monkeypatch.setattr(vr, "_get_json", lambda url: feeds["endoflife" if "endoflife" in url else "wordpress"])
    monkeypatch.setattr(vr, "_image_exists", lambda image: True)
    base = [s for s in stacks.list_stacks(available_only=False, refreshed=False) if s["id"] == "wordpress"]
    overlay, errors = vr.refresh(base)
    assert not errors
    merged = vr.apply_overlay(base[0], overlay)
    assert merged["versions"][0] == "8.9"
    assert merged["default_app_version"] == "99.1"
    assert stacks.validate_app_version(merged, "8.3", None) == "99.1"
    ids = [a["id"] for a in merged["app_versions"]]
    assert "1.0" not in ids and ids[0] == "99.1"
    assert set(base[0]["versions"]) < set(merged["versions"])
    old = {a["id"]: a["php"] for a in merged["app_versions"]}
    assert "8.9" not in old["6.8"] and "8.9" not in old["7.1"]


def test_failed_source_keeps_earlier_results(monkeypatch, tmp_path):
    monkeypatch.setenv("MRMPANEL_DATA", str(tmp_path))
    stacks, all_stacks = _load(monkeypatch)
    from app.services import version_refresh as vr

    vr.overlay_path().write_text('{"python-flask": {"versions": ["3.99"]}}')

    def down(url):
        raise OSError("offline")

    monkeypatch.setattr(vr, "_get_json", down)
    overlay, errors = vr.refresh(stacks.list_stacks(available_only=False, refreshed=False))
    assert errors and overlay["python-flask"]["versions"] == ["3.99"]
