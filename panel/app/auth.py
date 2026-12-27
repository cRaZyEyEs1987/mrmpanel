from __future__ import annotations

import hashlib
import json
import secrets
import threading
import time
from pathlib import Path
from typing import Any

import bcrypt

from .config import get_settings


def _admin_path() -> Path:
    return get_settings().data_dir / "admin.json"


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def verify_bcrypt(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode(), password_hash.encode())
    except Exception:
        return False


def create_admin(username: str, password: str) -> None:
    path = _admin_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "username": username,
        "password_hash": hash_password(password),
        "role": "admin",
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    path.write_text(json.dumps(data, indent=2))
    path.chmod(0o600)


def load_admin() -> dict[str, Any] | None:
    path = _admin_path()
    if not path.exists():
        secrets_pw = get_settings().data_dir / "secrets" / "admin_password"
        if secrets_pw.exists():
            create_admin("admin", secrets_pw.read_text().strip())
        else:
            # Never fall back to a well-known password: generate a random one
            # and store it where the operator (root) can read it. Development
            # environments already write their own secrets/admin_password.
            password = secrets.token_urlsafe(16)
            try:
                secrets_pw.parent.mkdir(parents=True, exist_ok=True)
                secrets_pw.write_text(password)
                secrets_pw.chmod(0o600)
            except OSError:
                pass
            create_admin("admin", password)
    return json.loads(_admin_path().read_text())


def verify_admin_password(password: str, admin: dict[str, Any]) -> bool:
    if "password_hash" in admin:
        return verify_bcrypt(password, admin["password_hash"])
    if "password_sha256" in admin and "salt" in admin:
        digest = hashlib.sha256((admin["salt"] + password).encode()).hexdigest()
        if secrets.compare_digest(digest, admin["password_sha256"]):
            admin["password_hash"] = hash_password(password)
            admin.pop("password_sha256", None)
            admin.pop("salt", None)
            _admin_path().write_text(json.dumps(admin, indent=2))
            return True
    return False


def authenticate_admin(username: str, password: str) -> dict[str, Any] | None:
    admin = load_admin()
    if not admin or username != admin.get("username"):
        return None
    if not verify_admin_password(password, admin):
        return None
    return {"username": admin["username"], "role": "admin"}


def authenticate_hosting_user(username: str, password: str) -> dict[str, Any] | None:
    from .services.users import get_hosting_user, verify_panel_password

    meta = get_hosting_user(username)
    if not meta:
        return None
    if not verify_panel_password(meta, password):
        return None
    return {
        "username": meta["username"],
        "role": "user",
        "display_name": meta.get("display_name") or meta["username"],
    }


def authenticate(username: str, password: str) -> dict[str, Any] | None:
    """Try admin first, then hosting user panel login."""
    admin = authenticate_admin(username, password)
    if admin:
        return admin
    return authenticate_hosting_user(username, password)


def admin_totp_enabled() -> bool:
    admin = load_admin() or {}
    return bool(admin.get("totp_enabled") and admin.get("totp_secret"))


def admin_totp_secret() -> str | None:
    admin = load_admin() or {}
    secret = str(admin.get("totp_secret") or "").strip()
    return secret or None


def begin_admin_totp_enroll() -> dict[str, str]:
    """Create a pending TOTP secret for the admin (not enabled until confirm)."""
    import pyotp

    admin = load_admin() or {}
    secret = pyotp.random_base32()
    admin["totp_pending_secret"] = secret
    _admin_path().write_text(json.dumps(admin, indent=2))
    _admin_path().chmod(0o600)
    username = str(admin.get("username") or "admin")
    uri = pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name="mrmpanel")
    return {"secret": secret, "uri": uri}


def confirm_admin_totp_enroll(code: str) -> bool:
    import pyotp

    admin = load_admin() or {}
    secret = str(admin.get("totp_pending_secret") or "").strip()
    if not secret:
        raise ValueError("No pending TOTP enrollment")
    if not pyotp.TOTP(secret).verify(code.strip(), valid_window=1):
        return False
    admin["totp_secret"] = secret
    admin["totp_enabled"] = True
    admin.pop("totp_pending_secret", None)
    _admin_path().write_text(json.dumps(admin, indent=2))
    _admin_path().chmod(0o600)
    return True


def disable_admin_totp(password: str) -> None:
    admin = load_admin() or {}
    if not verify_admin_password(password, admin):
        raise ValueError("Password incorrect")
    admin["totp_enabled"] = False
    admin.pop("totp_secret", None)
    admin.pop("totp_pending_secret", None)
    _admin_path().write_text(json.dumps(admin, indent=2))
    _admin_path().chmod(0o600)


def verify_admin_totp(code: str) -> bool:
    import pyotp

    secret = admin_totp_secret()
    if not secret:
        return False
    return bool(pyotp.TOTP(secret).verify(str(code or "").strip(), valid_window=1))


class LoginThrottle:
    """In-memory brute-force throttle for panel logins.

    Counts failures per key over a rolling window; after a few free tries
    each further failure imposes an exponentially growing wait (capped),
    which makes online password guessing impractical while barely affecting
    humans who typo once or twice.
    """

    WINDOW_SEC = 600
    FREE_TRIES = 3
    MAX_DELAY_SEC = 300

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._fails: dict[str, list[float]] = {}

    def _prune(self, key: str, now: float) -> list[float]:
        attempts = [t for t in self._fails.get(key, []) if now - t < self.WINDOW_SEC]
        self._fails[key] = attempts
        return attempts

    def retry_after(self, key: str) -> int:
        now = time.time()
        with self._lock:
            attempts = self._prune(key, now)
        if len(attempts) <= self.FREE_TRIES:
            return 0
        delay = min(2 ** (len(attempts) - self.FREE_TRIES - 1), self.MAX_DELAY_SEC)
        wait = delay - (now - attempts[-1])
        return max(0, int(wait + 0.5))

    def record_failure(self, key: str) -> None:
        now = time.time()
        with self._lock:
            self._prune(key, now)
            self._fails.setdefault(key, []).append(now)

    def record_success(self, key: str) -> None:
        with self._lock:
            self._fails.pop(key, None)


login_throttle = LoginThrottle()


class AccountThrottle(LoginThrottle):
    """Limits guessing one account from many addresses."""

    FREE_TRIES = 20


account_throttle = AccountThrottle()


# ── Two-factor login for hosting users ────────────────────────────────


def user_totp_enabled(username: str) -> bool:
    from .services.users import get_hosting_user

    meta = get_hosting_user(username) or {}
    return bool(meta.get("totp_enabled") and meta.get("totp_secret"))


def begin_user_totp(username: str) -> dict[str, str]:
    import pyotp

    from .services.users import get_hosting_user, save_hosting_user

    meta = get_hosting_user(username)
    if not meta:
        raise ValueError("User not found")
    secret = pyotp.random_base32()
    meta["totp_pending_secret"] = secret
    save_hosting_user(meta)
    uri = pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name="mrmpanel")
    return {"secret": secret, "uri": uri}


def confirm_user_totp(username: str, code: str) -> bool:
    import pyotp

    from .services.users import get_hosting_user, save_hosting_user

    meta = get_hosting_user(username) or {}
    secret = str(meta.get("totp_pending_secret") or "")
    if not secret or not pyotp.TOTP(secret).verify(code.strip(), valid_window=1):
        return False
    meta.pop("totp_pending_secret")
    meta.update(totp_secret=secret, totp_enabled=True)
    save_hosting_user(meta)
    return True


def clear_user_totp(username: str) -> None:
    from .services.users import get_hosting_user, save_hosting_user

    meta = get_hosting_user(username)
    if not meta:
        return
    for key in ("totp_enabled", "totp_secret", "totp_pending_secret"):
        meta.pop(key, None)
    save_hosting_user(meta)


def verify_user_totp(username: str, code: str) -> bool:
    import pyotp

    from .services.users import get_hosting_user

    secret = str((get_hosting_user(username) or {}).get("totp_secret") or "")
    return bool(secret) and pyotp.TOTP(secret).verify(str(code or "").strip(), valid_window=1)


def is_admin(user: dict[str, Any] | None) -> bool:
    return bool(user and user.get("role") == "admin")


def is_hosting_user(user: dict[str, Any] | None) -> bool:
    return bool(user and user.get("role") == "user")
