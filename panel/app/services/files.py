"""Path-safe file manager under /home/<user>/ (optionally scoped to a site)."""

from __future__ import annotations

import os
import pwd
import shutil
import stat
from pathlib import Path
from typing import Any

from .users import grant_operator_access, user_home


TEXT_EXTENSIONS = {
    ".txt",
    ".md",
    ".html",
    ".htm",
    ".css",
    ".js",
    ".json",
    ".yml",
    ".yaml",
    ".xml",
    ".php",
    ".py",
    ".env",
    ".ini",
    ".conf",
    ".cfg",
    ".sh",
    ".log",
    ".sql",
    ".htaccess",
}


def _home(username: str) -> Path:
    home = user_home(username)
    if not home.is_dir():
        raise FileNotFoundError(f"Home not found for {username}")
    return home.resolve()


def _scope_root(username: str, scope_rel: str = "") -> Path:
    """Absolute directory that browsing is confined to (home or site folder)."""
    home = _home(username)
    raw = (scope_rel or "").strip().strip("/")
    if not raw:
        return home
    root = (home / raw).resolve()
    try:
        root.relative_to(home)
    except ValueError as exc:
        raise PermissionError("Scope escapes user home") from exc
    if not root.is_dir():
        raise FileNotFoundError(f"Scope not found: {raw}")
    return root


def site_scope_rel(site: dict[str, Any]) -> str:
    """Return home-relative path to the site file tree (e.g. domains/example.com)."""
    from .sites import site_files_directory

    username = str(site.get("username") or "")
    path = site_files_directory(site)
    if not path:
        domain = str(site.get("domain") or "").strip()
        if not username or not domain:
            raise FileNotFoundError("Site files not found")
        path = user_home(username) / "domains" / domain
        path.mkdir(parents=True, exist_ok=True)
        grant_operator_access(path)
    home = _home(username)
    return str(path.resolve().relative_to(home))


def resolve_user_path(username: str, rel: str = "", *, scope_rel: str = "") -> Path:
    """Resolve rel under home (or under scope_rel); reject escapes."""
    root = _scope_root(username, scope_rel)
    home = _home(username)
    raw = (rel or "").strip().lstrip("/")
    candidate = (root / raw).resolve() if raw else root
    try:
        candidate.relative_to(root)
        candidate.relative_to(home)
    except ValueError as exc:
        raise PermissionError("Path escapes allowed directory") from exc
    return candidate


def relative_display(username: str, path: Path, *, scope_rel: str = "") -> str:
    root = _scope_root(username, scope_rel)
    try:
        rel = path.resolve().relative_to(root)
    except ValueError:
        return ""
    return "" if str(rel) == "." else str(rel)


def list_dir(username: str, rel: str = "", *, scope_rel: str = "") -> dict[str, Any]:
    path = resolve_user_path(username, rel, scope_rel=scope_rel)
    if not path.exists():
        raise FileNotFoundError(rel or "/")
    if not path.is_dir():
        raise NotADirectoryError(rel or "/")
    root = _scope_root(username, scope_rel)
    entries: list[dict[str, Any]] = []
    for child in sorted(path.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
        try:
            st = child.lstat()
        except OSError:
            continue
        entries.append(
            {
                "name": child.name,
                "rel": relative_display(username, child, scope_rel=scope_rel),
                "is_dir": child.is_dir() and not child.is_symlink(),
                "is_link": child.is_symlink(),
                "size": st.st_size if not child.is_dir() else None,
                "mtime": int(st.st_mtime),
                "mode": stat.filemode(st.st_mode),
            }
        )
    cur = relative_display(username, path, scope_rel=scope_rel)
    parent = None
    if path != root:
        parent = relative_display(username, path.parent, scope_rel=scope_rel)
    return {
        "username": username,
        "rel": cur,
        "path": str(path),
        "scope_rel": (scope_rel or "").strip().strip("/"),
        "entries": entries,
        "parent": parent,
    }


def read_text_file(
    username: str, rel: str, *, scope_rel: str = "", max_bytes: int = 512_000
) -> dict[str, Any]:
    path = resolve_user_path(username, rel, scope_rel=scope_rel)
    if not path.is_file():
        raise FileNotFoundError(rel)
    if path.suffix.lower() not in TEXT_EXTENSIONS and path.name not in {
        "Dockerfile",
        "Makefile",
        "README",
    }:
        if path.suffix and path.stat().st_size > 64_000:
            raise ValueError("File type not editable in the panel")
    data = path.read_bytes()
    if len(data) > max_bytes:
        raise ValueError(f"File larger than {max_bytes} bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("File is not UTF-8 text") from exc
    return {
        "rel": relative_display(username, path, scope_rel=scope_rel),
        "content": text,
        "size": len(data),
    }


def write_text_file(
    username: str, rel: str, content: str, *, scope_rel: str = ""
) -> dict[str, Any]:
    path = resolve_user_path(username, rel, scope_rel=scope_rel)
    if path.exists() and path.is_dir():
        raise IsADirectoryError(rel)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    _chown_like_home(username, path)
    grant_operator_access(path, recursive=False)
    return {
        "rel": relative_display(username, path, scope_rel=scope_rel),
        "size": path.stat().st_size,
    }


def mkdir(username: str, rel: str, name: str, *, scope_rel: str = "") -> dict[str, Any]:
    name = name.strip().strip("/")
    if not name or "/" in name or name in {".", ".."}:
        raise ValueError("Invalid folder name")
    parent = resolve_user_path(username, rel, scope_rel=scope_rel)
    if not parent.is_dir():
        raise NotADirectoryError(rel or "/")
    target = resolve_user_path(username, str(Path(rel or "") / name), scope_rel=scope_rel)
    target.mkdir(parents=False, exist_ok=False)
    _chown_like_home(username, target)
    grant_operator_access(target, recursive=False)
    return {"rel": relative_display(username, target, scope_rel=scope_rel)}


def upload_file(
    username: str, rel: str, filename: str, data: bytes, *, scope_rel: str = ""
) -> dict[str, Any]:
    filename = Path(filename).name
    if not filename or filename in {".", ".."}:
        raise ValueError("Invalid filename")
    parent = resolve_user_path(username, rel, scope_rel=scope_rel)
    if not parent.is_dir():
        raise NotADirectoryError(rel or "/")
    target = resolve_user_path(
        username, str(Path(rel or "") / filename), scope_rel=scope_rel
    )
    if len(data) > 50 * 1024 * 1024:
        raise ValueError("Upload limited to 50 MB in the panel")
    target.write_bytes(data)
    _chown_like_home(username, target)
    grant_operator_access(target, recursive=False)
    return {
        "rel": relative_display(username, target, scope_rel=scope_rel),
        "size": len(data),
    }


def delete_path(username: str, rel: str, *, scope_rel: str = "") -> dict[str, Any]:
    if not rel or rel.strip() in {"", ".", "/"}:
        raise PermissionError("Cannot delete the site or home root")
    path = resolve_user_path(username, rel, scope_rel=scope_rel)
    root = _scope_root(username, scope_rel)
    if path == root or path == _home(username):
        raise PermissionError("Cannot delete the site or home root")
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        path.unlink()
    return {"deleted": rel}


def _chown_like_home(username: str, path: Path) -> None:
    try:
        info = pwd.getpwnam(username)
        os.chown(path, info.pw_uid, info.pw_gid)
    except (KeyError, OSError, PermissionError):
        pass
