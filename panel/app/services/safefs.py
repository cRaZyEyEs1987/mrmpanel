"""File operations inside hosting homes that never follow a symlink.

The panel runs as root, but everything under /home/<user> is controlled by
that user. Every path here is walked one component at a time from the trusted
home root with O_NOFOLLOW, so a link planted (or swapped in) by a user makes
the operation fail instead of reaching outside the home.
"""

from __future__ import annotations

import errno
import fcntl
import logging
import os
import shutil
import stat
import struct
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from ..config import get_settings

log = logging.getLogger("mrmpanel.safefs")

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK

_FS_IOC_GETFLAGS = 0x80086601
_FS_IOC_SETFLAGS = 0x40086602
_FS_APPEND_FL = 0x00000020


class UnsafePath(PermissionError):
    pass


def _split(path: Path | str) -> tuple[Path, list[str]]:
    root = Path(os.path.realpath(get_settings().home_root))
    raw = Path(path)
    for base in (Path(get_settings().home_root), root):
        try:
            rel = raw.relative_to(base)
            break
        except ValueError:
            continue
    else:
        raise UnsafePath(f"Path is outside the hosting homes: {path}")
    if ".." in rel.parts:
        raise UnsafePath(f"Path is outside the hosting homes: {path}")
    return root, list(rel.parts)


@contextmanager
def open_dir(
    path: Path | str, *, create: bool = False, owner: tuple[int, int] | None = None
) -> Iterator[int]:
    """Yield a descriptor for a directory reached without following links."""
    root, parts = _split(path)
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in parts:
            try:
                nxt = os.open(part, _DIR_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                made = True
                try:
                    os.mkdir(part, 0o755, dir_fd=fd)
                except FileExistsError:
                    made = False
                nxt = os.open(part, _DIR_FLAGS, dir_fd=fd)
                if made and owner:
                    _fchown(nxt, owner)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise UnsafePath(f"Not a real directory: {path}") from exc
                raise
            os.close(fd)
            fd = nxt
        yield fd
    finally:
        os.close(fd)


def _fchown(fd: int, owner: tuple[int, int]) -> None:
    if os.geteuid() == 0:
        os.fchown(fd, *owner)


@contextmanager
def open_file(
    path: Path | str, flags: int = os.O_RDONLY, mode: int = 0o644
) -> Iterator[int]:
    """Yield a descriptor for a regular file reached without following links."""
    path = Path(path)
    with open_dir(path.parent) as parent:
        try:
            fd = os.open(path.name, flags | _FILE_FLAGS, mode, dir_fd=parent)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise UnsafePath(f"Refusing to follow a link: {path}") from exc
            raise
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise UnsafePath(f"Not a regular file: {path}")
        yield fd
    finally:
        os.close(fd)


def read_bytes(path: Path | str, max_bytes: int | None = None) -> bytes:
    with open_file(path) as fd, os.fdopen(os.dup(fd), "rb") as fh:
        data = fh.read() if max_bytes is None else fh.read(max_bytes + 1)
    if max_bytes is not None and len(data) > max_bytes:
        raise ValueError(f"File larger than {max_bytes} bytes")
    return data


def read_text(path: Path | str) -> str:
    return read_bytes(path).decode("utf-8", errors="replace")


def is_file(path: Path | str) -> bool:
    try:
        with open_file(path):
            return True
    except (OSError, ValueError):
        return False


def write_bytes(
    path: Path | str,
    data: bytes,
    *,
    owner: tuple[int, int] | None = None,
    mode: int = 0o644,
) -> None:
    """Create or overwrite a file. A new file is given to ``owner``."""
    path = Path(path)
    existed = True
    with open_dir(path.parent) as parent:
        try:
            os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            existed = False
    with open_file(path, os.O_WRONLY | os.O_CREAT, mode) as fd:
        # A second hard link could be a file from somewhere else.
        if os.fstat(fd).st_nlink > 1:
            raise UnsafePath(f"Refusing to write a hard-linked file: {path}")
        os.ftruncate(fd, 0)
        with os.fdopen(os.dup(fd), "wb") as fh:
            fh.write(data)
        if owner and not existed:
            _fchown(fd, owner)


def write_text(path: Path | str, text: str, **kwargs) -> None:
    write_bytes(path, text.encode("utf-8"), **kwargs)


def walk(path: Path | str) -> Iterator[tuple[str, list[str], list[str], int]]:
    """os.fwalk from a safely opened directory: (relative dir, dirs, files, fd).

    Links are reported among dirs/files but never descended into.
    """
    with open_dir(path) as top:
        for rel, dirs, files, fd in os.fwalk(".", dir_fd=top, follow_symlinks=False):
            yield ("" if rel == "." else os.path.normpath(rel)), dirs, files, fd


def chown_tree(path: Path | str, uid: int, gid: int) -> None:
    if os.geteuid() != 0:
        return
    with open_dir(path) as top:
        os.fchown(top, uid, gid)
    for _rel, dirs, files, fd in walk(path):
        for name in dirs + files:
            try:
                os.chown(name, uid, gid, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                pass


def rmtree(path: Path | str) -> None:
    path = Path(path)
    with open_dir(path.parent) as parent:
        shutil.rmtree(path.name, dir_fd=parent)


def unlink(path: Path | str, *, missing_ok: bool = False) -> None:
    path = Path(path)
    try:
        with open_dir(path.parent) as parent:
            os.unlink(path.name, dir_fd=parent)
    except FileNotFoundError:
        if not missing_ok:
            raise


def clear_dir(path: Path | str, keep: frozenset[str] = frozenset()) -> None:
    """Empty a folder. Folders named in ``keep`` survive, at any depth."""
    with open_dir(path) as fd:
        _clear_fd(fd, keep)


def _clear_fd(fd: int, keep: frozenset[str]) -> None:
    for name in os.listdir(fd):
        if not stat.S_ISDIR(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode):
            os.unlink(name, dir_fd=fd)
        elif not keep:
            shutil.rmtree(name, dir_fd=fd)
        elif name not in keep:
            child = os.open(name, _DIR_FLAGS, dir_fd=fd)
            try:
                _clear_fd(child, keep)
                empty = not os.listdir(child)
            finally:
                os.close(child)
            if empty:
                os.rmdir(name, dir_fd=fd)


def chown_dir(path: Path | str, owner: tuple[int, int]) -> None:
    """chown a folder itself, not its contents."""
    with open_dir(path) as fd:
        _fchown(fd, owner)


def set_owner(parent_fd: int, name: str, owner: tuple[int, int]) -> None:
    """chown one entry without following a link."""
    if os.geteuid() != 0:
        return
    os.chown(name, *owner, dir_fd=parent_fd, follow_symlinks=False)


def set_append_only(fd: int, on: bool) -> bool:
    """Toggle the append-only flag on an open directory.

    While set, entries can be created but not renamed or removed, and the
    directory itself cannot be renamed, so a user cannot swap it for a link.
    """
    if os.geteuid() != 0:
        return False
    try:
        buf = fcntl.ioctl(fd, _FS_IOC_GETFLAGS, struct.pack("i", 0))
        flags = struct.unpack("i", buf)[0]
        new = flags | _FS_APPEND_FL if on else flags & ~_FS_APPEND_FL
        if new != flags:
            fcntl.ioctl(fd, _FS_IOC_SETFLAGS, struct.pack("i", new))
        return True
    except OSError as exc:
        log.warning("append-only flag is not supported here: %s", exc)
        return False


@contextmanager
def unlocked(directory: Path | str) -> Iterator[None]:
    """Temporarily allow removing entries from a locked directory."""
    with open_dir(directory) as fd:
        locked = False
        if os.geteuid() == 0:
            try:
                buf = fcntl.ioctl(fd, _FS_IOC_GETFLAGS, struct.pack("i", 0))
                locked = bool(struct.unpack("i", buf)[0] & _FS_APPEND_FL)
            except OSError:
                pass
        if locked:
            set_append_only(fd, False)
        try:
            yield
        finally:
            if locked:
                set_append_only(fd, True)
