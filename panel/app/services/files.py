"""Path-safe file manager under /home/<user>/."""

from __future__ import annotations

import os
import pwd
import shutil
import stat
from pathlib import Path
from typing import Any

from ..config import get_settings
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


def resolve_user_path(username: str, rel: str = "") -> Path:
    """Resolve rel under the user's home; reject escapes."""
    home = _home(username)
    raw = (rel or "").strip().lstrip("/")
    candidate = (home / raw).resolve() if raw else home
    try:
        candidate.relative_to(home)
    except ValueError as exc:
        raise PermissionError("Path escapes user home") from exc
    return candidate


def relative_display(username: str, path: Path) -> str:
    home = _home(username)
    try:
        rel = path.resolve().relative_to(home)
    except ValueError:
        return ""
    return "" if str(rel) == "." else str(rel)


def list_dir(username: str, rel: str = "") -> dict[str, Any]:
    path = resolve_user_path(username, rel)
    if not path.exists():
        raise FileNotFoundError(rel or "/")
    if not path.is_dir():
        raise NotADirectoryError(rel or "/")
    entries: list[dict[str, Any]] = []
    for child in sorted(path.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
        try:
            st = child.lstat()
        except OSError:
            continue
        entries.append(
            {
                "name": child.name,
                "rel": relative_display(username, child),
                "is_dir": child.is_dir() and not child.is_symlink(),
                "is_link": child.is_symlink(),
                "size": st.st_size if not child.is_dir() else None,
                "mtime": int(st.st_mtime),
                "mode": stat.filemode(st.st_mode),
            }
        )
    return {
        "username": username,
        "rel": relative_display(username, path),
        "path": str(path),
        "entries": entries,
        "parent": relative_display(username, path.parent) if path != _home(username) else None,
    }


def read_text_file(username: str, rel: str, *, max_bytes: int = 512_000) -> dict[str, Any]:
    path = resolve_user_path(username, rel)
    if not path.is_file():
        raise FileNotFoundError(rel)
    if path.suffix.lower() not in TEXT_EXTENSIONS and path.name not in {
        "Dockerfile",
        "Makefile",
        "README",
    }:
        # Allow empty suffix small files
        if path.suffix and path.stat().st_size > 64_000:
            raise ValueError("File type not editable in the panel")
    data = path.read_bytes()
    if len(data) > max_bytes:
        raise ValueError(f"File larger than {max_bytes} bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("File is not UTF-8 text") from exc
    return {"rel": relative_display(username, path), "content": text, "size": len(data)}


def write_text_file(username: str, rel: str, content: str) -> dict[str, Any]:
    path = resolve_user_path(username, rel)
    if path.exists() and path.is_dir():
        raise IsADirectoryError(rel)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    _chown_like_home(username, path)
    grant_operator_access(path, recursive=False)
    return {"rel": relative_display(username, path), "size": path.stat().st_size}


def mkdir(username: str, rel: str, name: str) -> dict[str, Any]:
    name = name.strip().strip("/")
    if not name or "/" in name or name in {".", ".."}:
        raise ValueError("Invalid folder name")
    parent = resolve_user_path(username, rel)
    if not parent.is_dir():
        raise NotADirectoryError(rel or "/")
    target = resolve_user_path(username, str(Path(rel or "") / name))
    target.mkdir(parents=False, exist_ok=False)
    _chown_like_home(username, target)
    grant_operator_access(target, recursive=False)
    return {"rel": relative_display(username, target)}


def upload_file(username: str, rel: str, filename: str, data: bytes) -> dict[str, Any]:
    filename = Path(filename).name
    if not filename or filename in {".", ".."}:
        raise ValueError("Invalid filename")
    parent = resolve_user_path(username, rel)
    if not parent.is_dir():
        raise NotADirectoryError(rel or "/")
    target = resolve_user_path(username, str(Path(rel or "") / filename))
    if len(data) > 50 * 1024 * 1024:
        raise ValueError("Upload limited to 50 MB in the panel")
    target.write_bytes(data)
    _chown_like_home(username, target)
    grant_operator_access(target, recursive=False)
    return {"rel": relative_display(username, target), "size": len(data)}


def delete_path(username: str, rel: str) -> dict[str, Any]:
    if not rel or rel.strip() in {"", ".", "/"}:
        raise PermissionError("Cannot delete home root")
    path = resolve_user_path(username, rel)
    home = _home(username)
    if path == home:
        raise PermissionError("Cannot delete home root")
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
