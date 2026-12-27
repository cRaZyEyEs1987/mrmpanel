"""Welcome site seeding.

At install time, the hostname's parent domain (server1.example.com ->
example.com) is deployed as a static site owned by the ``admin`` hosting
account, with a branded landing page already in place. This gives every new
install a working managed site out of the box — proof that web hosting,
routing and certificates are wired up, and a placeholder owners can replace.
"""

from __future__ import annotations

import re
import secrets as _secrets
from pathlib import Path
from typing import Any

SECRETS_DIR = Path("/var/lib/mrmpanel/secrets")

WELCOME_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{domain} — hosted by mrmpanel</title>
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body {
    min-height: 100vh;
    display: flex; align-items: center; justify-content: center;
    background: linear-gradient(180deg, #0f1b2d 0%, #0a1420 100%);
    font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
    color: #f5f7fa;
  }
  .card { text-align: center; padding: 3rem 2rem; max-width: 560px; }
  .logo {
    display: inline-flex; flex-direction: column; gap: 5px;
    margin-bottom: 2rem;
  }
  .logo span {
    display: block; width: 88px; height: 17px;
    background: #f0f4f8; border-radius: 4px;
    position: relative;
  }
  .logo span::before {
    content: ""; position: absolute; left: 8px; top: 50%;
    width: 7px; height: 7px; border-radius: 50%;
    transform: translateY(-50%); background: #22d3ee;
  }
  .logo span:nth-child(2)::before { background: #10949c; }
  h1 { font-size: 2.2rem; font-weight: 700; letter-spacing: -0.02em; }
  h1 .tld { color: #22d3ee; }
  p.sub {
    margin-top: 0.9rem; color: #94b2cd; font-size: 1.05rem; line-height: 1.55;
  }
  .badge {
    display: inline-block; margin-top: 2rem; padding: 0.5rem 1.2rem;
    border: 1.5px solid #2dd4bf; border-radius: 999px;
    color: #2dd4bf; font-size: 0.85rem; font-weight: 600;
    letter-spacing: 0.06em; text-transform: uppercase;
  }
  p.hint { margin-top: 1.4rem; color: #5f7c95; font-size: 0.85rem; }
</style>
</head>
<body>
  <div class="card">
    <div class="logo"><span></span><span></span><span></span></div>
    <h1>{domain_html}</h1>
    <p class="sub">This domain is hosted on its own server and ready for your
    website. Replace this page with your content to go live.</p>
    <div class="badge">Powered by mrmpanel</div>
    <p class="hint">Free &amp; open-source hosting control panel — manage this site from the panel.</p>
  </div>
</body>
</html>
"""


def base_domain_from_hostname(hostname: str) -> str | None:
    """server1.example.co.za -> example.co.za (strip the first label).

    Returns None when the hostname has no parent domain worth using
    (bare TLD-less names, single-label hosts, or already a bare domain).
    """
    parts = [p for p in hostname.strip().lower().split(".") if p]
    if len(parts) < 3:
        return None
    candidate = ".".join(parts[1:])
    if not re.fullmatch(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?", candidate):
        return None
    return candidate


def _write_welcome_page(domain_dir: Path, domain: str) -> None:
    lead, _, rest = domain.partition(".")
    domain_html = f"{lead}<span class=\"tld\">.{rest}</span>" if rest else domain
    html = WELCOME_HTML.replace("{domain_html}", domain_html).replace("{domain}", domain)
    from . import safefs, users

    try:
        username = domain_dir.relative_to(users.user_home("")).parts[0]
    except (ValueError, IndexError):
        username = ""
    safefs.write_text(domain_dir / "index.html", html, owner=users.owner_ids(username))


def ensure_welcome_site(server_hostname: str, *, username: str = "admin") -> dict[str, Any] | None:
    """Create the admin-owned welcome site for the hostname's parent domain.

    Idempotent and non-fatal by design: existing users/sites are reused,
    and callers should treat exceptions as warnings, never install failures.
    """
    from . import sites, users

    domain = base_domain_from_hostname(server_hostname)
    if not domain:
        return None

    if not users.get_hosting_user(username):
        password = _secrets.token_urlsafe(12)
        users.create_hosting_user(username, password, display_name="Administrator")
        try:
            SECRETS_DIR.mkdir(parents=True, exist_ok=True)
            pw_file = SECRETS_DIR / "admin_hosting_password"
            pw_file.write_text(password)
            pw_file.chmod(0o600)
        except OSError:
            pass

    existing = next(
        (
            s
            for s in sites.list_sites_for_user(username)
            if str(s.get("domain") or "").lower() == domain
        ),
        None,
    )
    # This runs on every install and upgrade. Only a site created right now gets
    # the welcome page: an existing homepage belongs to its owner.
    if not existing:
        sites.deploy_site(username, domain, "static-nginx", None)
        domain_dir = users.ensure_domain_dir(username, domain)
        _write_welcome_page(domain_dir, domain)
    return {"username": username, "domain": domain}
