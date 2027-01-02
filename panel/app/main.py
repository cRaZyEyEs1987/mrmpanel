from __future__ import annotations

import ipaddress
import logging
import os
import re
import secrets
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from fastapi import FastAPI, Form, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
)
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from . import auth as auth_mod
from .auth import authenticate, is_admin, is_hosting_user
from .config import ensure_data_dirs, get_settings, load_features, save_features
from .csrf import CSRFMiddleware, ensure_csrf_token
from .services import adminer as adminer_svc
from .services import (
    alerts,
    antivirus,
    backups,
    certs,
    cron,
    databases,
    deploy_jobs,
    dns,
    domains,
    git_deploy,
    mail,
    panel_http,
    plans,
    plugins,
    runtime,
    safefs,
    server_health,
    site_backups,
    site_logs,
    sites,
    spam,
    stacks,
    statuscache,
    updates,
    users,
    virtualmin_import,
    virtualmin_remote,
    webmail_sso,
    wp_actions,
)
from .services import (
    files as files_svc,
)

ensure_data_dirs()
settings = get_settings()
if os.geteuid() == 0:
    for _note in users.harden_all_homes():
        logging.getLogger("mrmpanel").warning("could not secure a home: %s", _note)
    try:
        adminer_svc.sync_routes()
    except OSError as _exc:
        logging.getLogger("mrmpanel").warning("could not write Adminer routes: %s", _exc)
_features_boot = load_features()
_https_only_sessions = not bool(_features_boot.get("panel_http_public", True))

app = FastAPI(title="mrmpanel", docs_url=None, redoc_url=None)
# CSRF must be inside SessionMiddleware so request.session is available.
app.add_middleware(CSRFMiddleware)
app.add_middleware(
    SessionMiddleware,
    secret_key=settings.secret_key,
    session_cookie=settings.session_cookie,
    same_site="lax",
    https_only=_https_only_sessions,
)

BASE = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(BASE / "templates"))
templates.env.globals["site_version"] = sites.site_display_version
templates.env.filters["stack_families"] = stacks.stack_families
templates.env.filters["eol_versions"] = stacks.eol_versions
templates.env.globals["format_limit"] = plans.format_limit
app.mount("/static", StaticFiles(directory=str(BASE / "static")), name="static")

assets = settings.assets_dir
if assets.exists():
    app.mount("/assets", StaticFiles(directory=str(assets)), name="assets")


def current_user(request: Request) -> dict[str, Any] | None:
    return request.session.get("user")


def ctx(request: Request, **extra: Any) -> dict[str, Any]:
    user = current_user(request)
    admin = is_admin(user)
    hosting_users = users.list_hosting_users() if admin else []
    allowed_users = {item["username"] for item in hosting_users}
    selected_user = str(request.session.get("admin_selected_user") or "")
    if selected_user not in allowed_users:
        selected_user = hosting_users[0]["username"] if hosting_users else ""
        if admin and selected_user:
            request.session["admin_selected_user"] = selected_user
        elif admin:
            request.session.pop("admin_selected_user", None)
    return {
        "request": request,
        "user": user,
        "is_admin": admin,
        "is_user": is_hosting_user(user),
        "features": load_features(),
        "title": settings.panel_title,
        "admin_users": hosting_users,
        "selected_user": selected_user,
        "csrf_token": ensure_csrf_token(request),
        **extra,
    }


def connection_status(request: Request) -> dict[str, Any]:
    """Describe the URL and transport used by this browser request."""
    forwarded_proto = request.headers.get("x-forwarded-proto", "")
    scheme = (forwarded_proto.split(",", 1)[0].strip() or request.url.scheme).lower()
    forwarded_host = request.headers.get("x-forwarded-host", "")
    authority = (
        forwarded_host.split(",", 1)[0].strip()
        or request.headers.get("host", "")
        or request.url.netloc
    )
    if authority.startswith("["):
        hostname = authority.split("]", 1)[0].lstrip("[")
    elif authority.count(":") == 1:
        hostname = authority.rsplit(":", 1)[0]
    else:
        hostname = authority
    return {
        "scheme": scheme,
        "secure": scheme == "https",
        "authority": authority,
        "hostname": hostname.lower().rstrip("."),
        "url": f"{scheme}://{authority}/",
    }


def require_admin(request: Request) -> dict[str, Any] | RedirectResponse:
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    if not is_admin(user):
        return RedirectResponse("/u/", status_code=303)
    return user


def require_hosting_user(request: Request) -> dict[str, Any] | RedirectResponse:
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    if not is_hosting_user(user):
        return RedirectResponse("/", status_code=303)
    return user


def selected_admin_user(request: Request) -> str:
    """Selected account scope; default to the first hosting user."""
    selected = str(request.session.get("admin_selected_user") or "")
    if selected and users.get_hosting_user(selected):
        return selected
    hosting_users = users.list_hosting_users()
    if hosting_users:
        selected = hosting_users[0]["username"]
        request.session["admin_selected_user"] = selected
        return selected
    request.session.pop("admin_selected_user", None)
    return ""


# ── Auth ──────────────────────────────────────────────────────────────


def _client_ip(request: Request) -> str:
    """The address to throttle. X-Forwarded-For is only believed when the
    connection comes from our own proxy (loopback or a Docker network), and
    then only its last entry, which the proxy wrote itself."""
    peer = request.client.host if request.client else ""
    try:
        address = ipaddress.ip_address(peer)
        proxied = address.is_loopback or address.is_private
    except ValueError:
        proxied = False
    if proxied:
        forwarded = request.headers.get("x-forwarded-for", "")
        last = forwarded.rsplit(",", 1)[-1].strip()
        if last:
            return last
    return peer


def _login_throttle_key(request: Request, username: str) -> str:
    return f"{username.strip().lower()}|{_client_ip(request)}"


@app.get("/internal/dbadmin-auth")
async def dbadmin_auth(request: Request):
    """Traefik asks this before passing anything to Adminer."""
    query = parse_qs(urlsplit(request.headers.get("x-forwarded-uri", "")).query)
    token = (query.get("mrm_token") or [""])[0]
    if token and adminer_svc.check_token(token, adminer_svc.LAUNCH_SECONDS):
        response = PlainTextResponse("ok")
        response.set_cookie(
            adminer_svc.GATE_COOKIE,
            adminer_svc.make_token(),
            max_age=adminer_svc.SESSION_SECONDS,
            path="/dbadmin",
            secure=True,
            httponly=True,
            samesite="lax",
        )
        return response
    cookie = request.cookies.get(adminer_svc.GATE_COOKIE, "")
    if cookie and adminer_svc.check_token(cookie, adminer_svc.SESSION_SECONDS):
        return PlainTextResponse("ok")
    return PlainTextResponse(
        "Open the database from the mrmpanel Databases page.", status_code=401
    )


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    user = current_user(request)
    if user:
        if is_admin(user):
            return RedirectResponse("/", status_code=303)
        return RedirectResponse("/u/", status_code=303)
    return templates.TemplateResponse(request, "login.html", ctx(request, error=None))


@app.post("/login")
async def login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
):
    key = _login_throttle_key(request, username)
    account = username.strip().lower()
    wait = max(
        auth_mod.login_throttle.retry_after(key),
        auth_mod.account_throttle.retry_after(account),
    )
    if wait > 0:
        return templates.TemplateResponse(request, 
            "login.html",
            ctx(request, error=f"Too many failed attempts — try again in {wait} seconds"),
            status_code=429,
        )
    user = authenticate(username.strip(), password)
    if not user:
        auth_mod.login_throttle.record_failure(key)
        auth_mod.account_throttle.record_failure(account)
        return templates.TemplateResponse(request, 
            "login.html",
            ctx(request, error="Invalid username or password"),
            status_code=401,
        )
    auth_mod.login_throttle.record_success(key)
    needs_code = (
        auth_mod.admin_totp_enabled()
        if is_admin(user)
        else auth_mod.user_totp_enabled(user["username"])
    )
    if needs_code:
        request.session.pop("user", None)
        request.session["pending_2fa"] = user
        return RedirectResponse("/login/totp", status_code=303)
    request.session.pop("pending_2fa", None)
    request.session["user"] = user
    if is_admin(user):
        return RedirectResponse("/", status_code=303)
    return RedirectResponse("/u/", status_code=303)


@app.get("/login/totp", response_class=HTMLResponse)
async def login_totp_page(request: Request):
    pending = request.session.get("pending_2fa")
    if not pending:
        return RedirectResponse("/login", status_code=303)
    return templates.TemplateResponse(request, 
        "login_totp.html",
        ctx(request, error=None, pending_username=pending.get("username")),
    )


@app.post("/login/totp")
async def login_totp_submit(request: Request, code: str = Form(...)):
    pending = request.session.get("pending_2fa")
    if not pending:
        return RedirectResponse("/login", status_code=303)
    key = _login_throttle_key(request, str(pending.get("username") or "") + "|totp")
    wait = auth_mod.login_throttle.retry_after(key)
    if wait > 0:
        return templates.TemplateResponse(request, 
            "login_totp.html",
            ctx(
                request,
                error=f"Too many failed attempts — try again in {wait} seconds",
                pending_username=pending.get("username"),
            ),
            status_code=429,
        )
    valid = (
        auth_mod.verify_admin_totp(code)
        if is_admin(pending)
        else auth_mod.verify_user_totp(str(pending.get("username") or ""), code)
    )
    if not valid:
        auth_mod.login_throttle.record_failure(key)
        return templates.TemplateResponse(request, 
            "login_totp.html",
            ctx(
                request,
                error="Invalid authenticator code",
                pending_username=pending.get("username"),
            ),
            status_code=401,
        )
    auth_mod.login_throttle.record_success(key)
    request.session.pop("pending_2fa", None)
    request.session["user"] = pending
    return RedirectResponse("/" if is_admin(pending) else "/u/", status_code=303)


@app.post("/logout")
async def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


@app.post("/admin/select-user")
async def admin_select_user(
    request: Request,
    username: str = Form(""),
    next_url: str = Form("/"),
):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = username.strip()
    if username and not users.get_hosting_user(username):
        hosting_users = users.list_hosting_users()
        username = hosting_users[0]["username"] if hosting_users else ""
    if username:
        request.session["admin_selected_user"] = username
    else:
        request.session.pop("admin_selected_user", None)
    if not next_url.startswith("/") or next_url.startswith("//"):
        next_url = "/"
    return RedirectResponse(next_url, status_code=303)


# ── Admin routes ───────────────────────────────────────────────────────

# Expensive dashboard probes (docker stats, systemctl, DNS, openssl) are
# refreshed in the background; page loads read snapshots instead of shelling
# out per request.
statuscache.register(
    "hostname_ssl",
    lambda: certs.hostname_ssl_status(load_features().get("hostname") or ""),
    300,
)
statuscache.register("network_health", server_health.network_health, 60)
statuscache.register("infra_rows", runtime.infra_service_rows, 30)
statuscache.register("panel_http", panel_http.panel_http_status, 60)
statuscache.register("site_rows", runtime.site_runtime_rows, 30)
statuscache.register("mail_gaps", runtime.mail_security_gaps, 120)


@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    features = load_features()
    hostname_ssl = statuscache.get("hostname_ssl")
    connection = connection_status(request)
    flash_ok = request.session.pop("dash_ok", None)
    flash_error = request.session.pop("dash_error", None)
    mail_svc = runtime.mail_service_status() if features.get("mail") else None
    gaps = statuscache.get("mail_gaps") if features.get("mail") else []
    refresh = request.query_params.get("refresh_updates") == "1"
    try:
        updates_info = updates.updates_status(refresh=refresh)
    except Exception as exc:  # noqa: BLE001
        updates_info = {
            "os": {"detail": str(exc), "up_to_date": True, "available": 0, "error": str(exc)},
            "panel": {"detail": str(exc), "update_available": False, "error": str(exc)},
            "cached": False,
        }
    return templates.TemplateResponse(request, 
        "dashboard.html",
        ctx(
            request,
            hostname_ssl=hostname_ssl,
            alerts=alerts.current(),
            connection=connection,
            network_health=statuscache.get("network_health"),
            mail_service=mail_svc,
            infra_services=statuscache.get("infra_rows"),
            panel_http=statuscache.get("panel_http"),
            site_runtime=statuscache.get("site_rows") if features.get("web") else [],
            mail_security_gaps=gaps,
            updates_info=updates_info,
            flash_ok=flash_ok,
            flash_error=flash_error,
            backup_card=backups.dashboard_card(),
        ),
    )


@app.post("/services/mail/{action}")
async def mail_service_control(request: Request, action: str):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    if not load_features().get("mail"):
        request.session["dash_error"] = "Mail is not installed on this server"
        return RedirectResponse("/", status_code=303)
    try:
        result = runtime.control_mail(action)
        if result.get("ok"):
            request.session["dash_ok"] = f"Mail container: {action} succeeded"
        else:
            request.session["dash_error"] = result.get("error") or f"Mail {action} failed"
    except Exception as exc:
        request.session["dash_error"] = str(exc)
    statuscache.invalidate("infra_rows")
    return RedirectResponse("/", status_code=303)


@app.post("/services/infra/{service_id}/{action}")
async def infra_service_control(request: Request, service_id: str, action: str):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    try:
        result = runtime.control_infra(service_id, action)
        label = result.get("label") or service_id
        if result.get("ok"):
            request.session["dash_ok"] = f"{label}: {action} succeeded"
        else:
            request.session["dash_error"] = (
                f"{label}: {result.get('error') or action + ' failed'}"
            )
    except Exception as exc:
        request.session["dash_error"] = str(exc)
    statuscache.invalidate("infra_rows")
    return RedirectResponse("/", status_code=303)


@app.post("/services/panel-http/{mode}")
async def panel_http_control(request: Request, mode: str):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    mode = mode.strip().lower()
    if mode not in {"enable", "disable"}:
        request.session["dash_error"] = "Unknown panel HTTP action"
        return RedirectResponse("/", status_code=303)
    try:
        result = panel_http.set_panel_http_public(mode == "enable")
        note = "; ".join(result.get("notes") or [])
        if mode == "disable":
            request.session["dash_ok"] = (
                "Public HTTP (:8080) disabled. Use HTTPS. " + note
            )
        else:
            request.session["dash_ok"] = "Public HTTP (:8080) re-enabled. " + note
    except Exception as exc:
        request.session["dash_error"] = str(exc)
    statuscache.invalidate("panel_http")
    return RedirectResponse("/", status_code=303)


@app.post("/api/updates/os")
async def api_updates_os(request: Request):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return {"error": "unauthorized"}
    try:
        job = updates.start_os_upgrade_job()
        return {"job_id": job["id"]}
    except Exception as exc:  # noqa: BLE001
        return {"error": str(exc)}


@app.post("/api/updates/panel")
async def api_updates_panel(request: Request):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return {"error": "unauthorized"}
    try:
        status = updates.check_panel_updates()
        if not status.get("update_available"):
            return {"error": status.get("detail") or "No panel update available"}
        job = updates.start_panel_upgrade_job()
        return {"job_id": job["id"]}
    except Exception as exc:  # noqa: BLE001
        return {"error": str(exc)}


@app.get("/api/updates/jobs/{job_id}")
async def api_updates_job(request: Request, job_id: str):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return {"error": "unauthorized"}
    job = deploy_jobs.get_job(job_id)
    if not job:
        return {"error": "Job not found"}
    return job


@app.get("/api/updates/active")
async def api_updates_active(request: Request):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return {"error": "unauthorized"}
    job = deploy_jobs.latest_active("os_upgrade") or deploy_jobs.latest_active("panel_upgrade")
    if not job:
        return {"active": False}
    return {"active": True, "job_id": job["id"], "kind": job.get("kind")}


@app.post("/services/sites/{site_id}/{action}")
async def site_service_control(request: Request, site_id: str, action: str):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    try:
        result = runtime.control_site(site_id, action)
        domain = result.get("domain") or site_id
        if result.get("ok"):
            request.session["dash_ok"] = f"{domain}: {action} succeeded"
        else:
            request.session["dash_error"] = (
                f"{domain}: {result.get('error') or action + ' failed'}"
            )
    except Exception as exc:
        request.session["dash_error"] = str(exc)
    statuscache.invalidate("site_rows")
    return RedirectResponse("/", status_code=303)


@app.post("/api/ssl/activate")
async def api_ssl_activate(request: Request):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return {"error": "unauthorized"}

    features = load_features()
    hostname = str(features.get("hostname") or "").strip().lower()
    job = deploy_jobs.create_job("activate_hostname_ssl", {"hostname": hostname})

    def work(progress: deploy_jobs.ProgressFn) -> dict[str, Any]:
        return certs.activate_hostname_ssl(progress)

    deploy_jobs.run_in_background(job["id"], work)
    return {"job_id": job["id"]}


@app.get("/api/ssl/jobs/{job_id}")
async def api_ssl_job(request: Request, job_id: str):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return {"error": "unauthorized"}
    job = deploy_jobs.get_job(job_id)
    if not job or job.get("kind") != "activate_hostname_ssl":
        return {"error": "not found"}
    return job


@app.get("/users", response_class=HTMLResponse)
async def users_page(request: Request):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    return templates.TemplateResponse(request, 
        "users.html",
        ctx(
            request,
            hosting_users=_users_with_quotas(),
            plan_list=plans.list_plans(),
            error=request.session.pop("users_error", None),
            ok=request.session.pop("users_ok", None),
        ),
    )


def _users_with_quotas() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for u in users.list_hosting_users():
        row = dict(u)
        try:
            row["quota"] = plans.user_quota_view(u["username"])
        except Exception:
            row["quota"] = None
        out.append(row)
    return out


@app.post("/users")
async def users_create(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    display_name: str = Form(""),
    plan_id: str = Form("unlimited"),
):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    error = ok = None
    try:
        users.create_hosting_user(
            username.strip(),
            password,
            display_name.strip(),
            plan_id=plan_id.strip() or plans.DEFAULT_PLAN_ID,
        )
        ok = f"User {username} created — they can sign in at /login"
    except Exception as e:
        error = str(e)
    return templates.TemplateResponse(request, 
        "users.html",
        ctx(
            request,
            hosting_users=_users_with_quotas(),
            plan_list=plans.list_plans(),
            error=error,
            ok=ok,
        ),
    )


@app.post("/users/{username}/plan")
async def users_set_plan(request: Request, username: str, plan_id: str = Form(...)):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    error = ok = None
    try:
        plan = plans.set_user_plan(username, plan_id.strip())
        ok = f"Assigned {username} to plan {plan['name']}"
    except Exception as e:
        error = str(e)
    return templates.TemplateResponse(request, 
        "users.html",
        ctx(
            request,
            hosting_users=_users_with_quotas(),
            plan_list=plans.list_plans(),
            error=error,
            ok=ok,
        ),
    )


@app.post("/users/{username}/2fa-reset")
async def users_2fa_reset(request: Request, username: str):
    """For a user who lost their authenticator."""
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    auth_mod.clear_user_totp(username)
    return RedirectResponse("/users", status_code=303)


@app.get("/users/{username}/delete", response_class=HTMLResponse)
async def users_delete_review(request: Request, username: str):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    target = username.strip()
    if not users.get_hosting_user(target):
        return RedirectResponse("/users", status_code=303)
    return templates.TemplateResponse(request, 
        "user_delete_review.html",
        ctx(
            request,
            target_user=target,
            inventory=users.deletion_inventory(target),
        ),
    )


@app.post("/users/{username}/delete")
async def users_delete(
    request: Request,
    username: str,
    remove_home: str = Form(""),
    cascade: str = Form(""),
    confirm: str = Form(""),
):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    error = ok = None
    try:
        do_cascade = cascade in {"1", "true", "on", "yes"} and confirm in {"1", "true", "on", "yes"}
        notes = users.delete_hosting_user(
            username.strip(),
            remove_home=remove_home in {"1", "true", "on", "yes"},
            cascade=do_cascade,
        )
        # Clear admin scope if we just deleted the selected user
        if request.session.get("admin_selected_user") == username.strip():
            request.session.pop("admin_selected_user", None)
        ok = f"User {username} deleted"
        if notes:
            ok += " — " + "; ".join(notes[:12])
    except Exception as e:
        error = str(e)
    if ok and not error:
        request.session["users_ok"] = ok
    if error:
        return templates.TemplateResponse(request, 
            "users.html",
            ctx(
                request,
                hosting_users=_users_with_quotas(),
                plan_list=plans.list_plans(),
                error=error,
                ok=ok,
            ),
        )
    return RedirectResponse("/users", status_code=303)


@app.post("/plans")
async def plans_create(
    request: Request,
    name: str = Form(...),
    disk_gb: str = Form(""),
    domains_limit: str = Form(""),
    sites_limit: str = Form(""),
    mailboxes_limit: str = Form(""),
):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    error = ok = None
    try:
        plan = plans.create_plan(
            name.strip(),
            disk_gb=disk_gb.strip() or None,
            domains=domains_limit.strip() or None,
            sites=sites_limit.strip() or None,
            mailboxes=mailboxes_limit.strip() or None,
        )
        ok = f"Plan {plan['name']} created"
    except Exception as e:
        error = str(e)
    return templates.TemplateResponse(request, 
        "users.html",
        ctx(
            request,
            hosting_users=_users_with_quotas(),
            plan_list=plans.list_plans(),
            error=error,
            ok=ok,
        ),
    )


@app.post("/plans/{plan_id}/delete")
async def plans_delete(request: Request, plan_id: str):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    error = ok = None
    try:
        plans.delete_plan(plan_id)
        ok = f"Plan {plan_id} deleted"
    except Exception as e:
        error = str(e)
    return templates.TemplateResponse(request, 
        "users.html",
        ctx(
            request,
            hosting_users=_users_with_quotas(),
            plan_list=plans.list_plans(),
            error=error,
            ok=ok,
        ),
    )


@app.post("/plans/{plan_id}/update")
async def plans_update(
    request: Request,
    plan_id: str,
    name: str = Form(...),
    disk_gb: str = Form(""),
    domains_limit: str = Form(""),
    sites_limit: str = Form(""),
    mailboxes_limit: str = Form(""),
):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    error = ok = None
    try:
        plan = plans.update_plan(
            plan_id,
            name=name.strip(),
            disk_gb=disk_gb.strip() or None,
            domains=domains_limit.strip() or None,
            sites=sites_limit.strip() or None,
            mailboxes=mailboxes_limit.strip() or None,
        )
        ok = f"Plan {plan['name']} updated"
    except Exception as e:
        error = str(e)
    return templates.TemplateResponse(request, 
        "users.html",
        ctx(
            request,
            hosting_users=_users_with_quotas(),
            plan_list=plans.list_plans(),
            error=error,
            ok=ok,
        ),
    )


def _domain_records_ctx(
    domain_list: list[dict[str, Any]],
    selected_domain: str = "",
) -> dict[str, Any]:
    """Build a DNS record view restricted to the domains in the current scope."""
    allowed = [str(item.get("domain") or "").lower() for item in domain_list]
    selected = selected_domain.strip().rstrip(".").lower()
    if selected not in allowed:
        selected = allowed[0] if allowed else ""

    rows: list[dict[str, Any]] = []
    dns_records_error = ""
    dns_records_source = ""
    if selected:
        features = load_features()
        if not features.get("dns"):
            dns_records_source = "external"
        else:
            try:
                if dns.zone_exists(selected):
                    rows = dns.zone_record_rows(selected)
                    dns_records_source = "this-server"
                else:
                    dns_records_source = "external"
            except Exception as exc:
                dns_records_error = str(exc)

    return {
        "record_domain": selected,
        "dns_record_rows": rows,
        "dns_records_source": dns_records_source,
        "dns_records_error": dns_records_error,
    }


def _enrich_domain_list(domain_list: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Attach public NS pointing + mail MX/SPF/DKIM/DMARC status for Domains pages."""
    return mail.attach_mail_security_status(dns.attach_nameserver_status(domain_list))



def _domains_guidance(domain_list: list, selected: str):
    names = [str(d.get("domain") or "") for d in domain_list if d.get("domain")]
    sel = (selected or "").strip().lower()
    if sel not in names:
        sel = names[0] if names else ""
    if not sel:
        return None
    return mail.dns_guidance(sel)


@app.get("/domains", response_class=HTMLResponse)
async def domains_page(request: Request):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    selected = selected_admin_user(request)
    domain_list = _enrich_domain_list(
        domains.list_domains_for_user(selected) if selected else domains.list_domains()
    )
    flash_ok = request.session.pop("domains_ok", None)
    flash_error = request.session.pop("domains_error", None)
    return templates.TemplateResponse(request, 
        "domains.html",
        ctx(
            request,
            domain_list=domain_list,
            hosting_users=users.list_hosting_users(),
            error=flash_error,
            ok=flash_ok,
            **_domain_records_ctx(
                domain_list,
                request.query_params.get("domain") or "",
            ),
            guidance=_domains_guidance(domain_list, request.query_params.get("domain") or ""),
        ),
    )


@app.post("/domains", response_class=HTMLResponse)
async def domains_create(
    request: Request,
    domain: str = Form(...),
    username: str = Form(""),
):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    selected = selected_admin_user(request)
    owner = selected or username.strip()
    error = ok = None
    try:
        meta = domains.add_domain(domain, owner, allow_delegation=True)
        ok = f"Domain {meta['domain']} assigned to {owner}"
        if meta.get("dns_error"):
            ok += f" (DNS warning: {meta['dns_error']})"
    except Exception as exc:
        error = str(exc)
    domain_list = _enrich_domain_list(
        domains.list_domains_for_user(selected) if selected else domains.list_domains()
    )
    return templates.TemplateResponse(request, 
        "domains.html",
        ctx(
            request,
            domain_list=domain_list,
            hosting_users=users.list_hosting_users(),
            error=error,
            ok=ok,
            **_domain_records_ctx(domain_list, meta["domain"] if ok else domain),
        ),
    )


@app.post("/domains/{domain_name}/delete")
async def domains_delete(request: Request, domain_name: str):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    selected = selected_admin_user(request)
    meta = domains.get_domain(domain_name)
    if meta and (not selected or meta.get("username") == selected):
        try:
            domains.delete_domain(domain_name)
        except ValueError:
            return RedirectResponse("/domains?delete=blocked", status_code=303)
    return RedirectResponse("/domains", status_code=303)


def _admin_domain_allowed(request: Request, domain_name: str) -> str:
    selected = selected_admin_user(request)
    name = domains.normalize_domain(domain_name)
    meta = domains.get_domain(name)
    if not meta:
        raise ValueError(f"Unknown domain: {name}")
    if selected and meta.get("username") != selected:
        raise ValueError(f"{name} is outside the selected account scope")
    return name


def _wants_json_response(request: Request) -> bool:
    accept = (request.headers.get("accept") or "").lower()
    return "application/json" in accept


def _dns_record_action_response(
    request: Request,
    domain: str,
    *,
    ok: str = "",
    error: str = "",
    admin: bool = True,
):
    if _wants_json_response(request):
        if error:
            return JSONResponse({"ok": False, "error": error}, status_code=400)
        return JSONResponse({"ok": True, "message": ok})
    if admin:
        if ok:
            request.session["domains_ok"] = ok
        if error:
            request.session["domains_error"] = error
        return RedirectResponse(f"/domains?domain={domain}#dns-records", status_code=303)
    if ok:
        request.session["u_domains_ok"] = ok
    if error:
        request.session["u_domains_error"] = error
    return RedirectResponse(f"/u/domains?domain={domain}#dns-records", status_code=303)


def _domains_record_redirect(request: Request, domain: str, *, ok: str = "", error: str = ""):
    return _dns_record_action_response(request, domain, ok=ok, error=error, admin=True)


@app.post("/domains/{domain_name}/records")
async def domains_record_add(
    request: Request,
    domain_name: str,
    name: str = Form(""),
    rtype: str = Form(...),
    value: str = Form(...),
    ttl: str = Form("3600"),
):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    try:
        domain = _admin_domain_allowed(request, domain_name)
        row = dns.add_zone_record(domain, name, rtype, value, ttl=int(ttl or 3600))
        return _domains_record_redirect(
            request,
            domain,
            ok=f"Added {row['type']} {row['name']} → {row['value']}",
        )
    except Exception as exc:  # noqa: BLE001
        try:
            domain = domains.normalize_domain(domain_name)
        except ValueError:
            domain = domain_name
        return _domains_record_redirect(request, domain, error=str(exc))


@app.post("/domains/{domain_name}/records/update")
async def domains_record_update(
    request: Request,
    domain_name: str,
    name: str = Form(...),
    rtype: str = Form(...),
    old_value: str = Form(...),
    value: str = Form(...),
    ttl: str = Form("3600"),
):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    try:
        domain = _admin_domain_allowed(request, domain_name)
        row = dns.update_zone_record(
            domain,
            name,
            rtype,
            old_value,
            value,
            ttl=int(ttl or 3600),
        )
        return _domains_record_redirect(
            request,
            domain,
            ok=f"Updated {row['type']} {row['name']}",
        )
    except Exception as exc:  # noqa: BLE001
        try:
            domain = domains.normalize_domain(domain_name)
        except ValueError:
            domain = domain_name
        return _domains_record_redirect(request, domain, error=str(exc))


@app.post("/domains/{domain_name}/records/delete")
async def domains_record_delete(
    request: Request,
    domain_name: str,
    name: str = Form(...),
    rtype: str = Form(...),
    value: str = Form(...),
):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    try:
        domain = _admin_domain_allowed(request, domain_name)
        dns.delete_zone_record(domain, name, rtype, value)
        return _domains_record_redirect(
            request,
            domain,
            ok=f"Deleted {rtype} {name}",
        )
    except Exception as exc:  # noqa: BLE001
        try:
            domain = domains.normalize_domain(domain_name)
        except ValueError:
            domain = domain_name
        return _domains_record_redirect(request, domain, error=str(exc))


def _admin_sites_ctx(
    request: Request,
    error: str | None = None,
    ok: str | None = None,
) -> dict[str, Any]:
    selected = selected_admin_user(request)
    return ctx(
        request,
        site_list=(
            sites.list_sites_for_user(selected) if selected else sites.list_sites()
        ),
        hosting_users=users.list_hosting_users(),
        managed_domains=(
            domains.list_domains_for_user(selected)
            if selected
            else domains.list_domains()
        ),
        stack_list=stacks.list_stacks(),
        error=error,
        ok=ok,
    )


def site_hostname(managed_domain: str, site_kind: str, subdomain: str = "") -> str:
    base = domains.normalize_domain(managed_domain)
    if site_kind == "domain":
        return base
    if site_kind != "subdomain":
        raise ValueError("Choose main domain or subdomain")
    label = subdomain.strip().strip(".").lower()
    if not label:
        raise ValueError("Enter a subdomain name")
    return domains.normalize_domain(f"{label}.{base}")


@app.get("/sites", response_class=HTMLResponse)
async def sites_page(request: Request):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    return templates.TemplateResponse(request, 
        "sites.html",
        _admin_sites_ctx(request),
    )


@app.post("/sites")
async def sites_create(
    request: Request,
    username: str = Form(""),
    managed_domain: str = Form(...),
    site_kind: str = Form("domain"),
    subdomain: str = Form(""),
    stack_id: str = Form(...),
    create_db: str = Form("auto"),
    version: str = Form(""),
    app_version: str = Form(""),
):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    error = ok = None
    try:
        owner = selected_admin_user(request) or username.strip()
        domain = site_hostname(managed_domain, site_kind, subdomain)
        _deploy(owner, domain, stack_id, create_db, version, app_version=app_version)
        ok = f"Deployed {domain} ({stack_id}) — open http://{domain}"
    except Exception as e:
        error = str(e)
    return templates.TemplateResponse(request, 
        "sites.html",
        _admin_sites_ctx(request, error=error, ok=ok),
    )


@app.post("/api/sites/deploy")
async def api_sites_deploy(request: Request):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return {"error": "unauthorized"}
    form = await request.form()
    username = selected_admin_user(request) or str(form.get("username", "")).strip()
    try:
        domain = site_hostname(
            str(form.get("managed_domain", "")),
            str(form.get("site_kind", "domain")),
            str(form.get("subdomain", "")),
        )
    except ValueError as exc:
        return {"error": str(exc)}
    stack_id = str(form.get("stack_id", "")).strip()
    create_db = str(form.get("create_db", "auto"))
    version = str(form.get("version", ""))
    app_version = str(form.get("app_version", ""))
    app_opts = {
        "wp_admin_user": str(form.get("wp_admin_user", "")).strip(),
        "wp_admin_password": str(form.get("wp_admin_password", "")).strip(),
        "wp_title": str(form.get("wp_title", "")).strip(),
        "wp_admin_email": str(form.get("wp_admin_email", "")).strip(),
        "app_name": str(form.get("app_name", "")).strip(),
    }
    if not username or not domain or not stack_id:
        return {"error": "username, domain, and stack_id are required"}

    job = deploy_jobs.create_job(
        "deploy_site",
        {"username": username, "domain": domain, "stack_id": stack_id},
    )

    def work(progress: deploy_jobs.ProgressFn) -> dict[str, Any]:
        return _deploy(
            username,
            domain,
            stack_id,
            create_db,
            version,
            progress=progress,
            app_opts=app_opts,
            app_version=app_version,
        )

    deploy_jobs.run_in_background(job["id"], work)
    return {"job_id": job["id"]}


@app.get("/api/sites/deploy/{job_id}")
async def api_sites_deploy_status(request: Request, job_id: str):
    user = current_user(request)
    if not user:
        return {"error": "unauthorized"}
    job = deploy_jobs.get_job(job_id)
    if not job:
        return {"error": "not found"}
    # Hosting users may only see jobs for themselves
    if is_hosting_user(user) and not is_admin(user):
        if job.get("meta", {}).get("username") != user.get("username"):
            return {"error": "forbidden"}
    return job


@app.post("/sites/{site_id}/ssl", response_class=HTMLResponse)
async def sites_enable_ssl(request: Request, site_id: str):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    error = ok = None
    try:
        existing = sites.get_site(site_id)
        selected = selected_admin_user(request)
        if selected and (not existing or existing.get("username") != selected):
            raise ValueError("Site is outside the selected account scope")
        site = sites.refresh_site_tls(site_id)
        ok = (
            f"Requested a free SSL certificate for {site['domain']}. "
            f"Give it about a minute, then open https://{site['domain']}"
        )
    except Exception as e:
        error = str(e)
    return templates.TemplateResponse(request, 
        "sites.html",
        _admin_sites_ctx(request, error=error, ok=ok),
    )


@app.post("/sites/{site_id}/delete")
async def sites_delete(
    request: Request,
    site_id: str,
    delete_db: str = Form(""),
):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    existing = sites.get_site(site_id)
    selected = selected_admin_user(request)
    error = None
    ok = None
    if existing and (not selected or existing.get("username") == selected):
        try:
            result = sites.delete_site(site_id, delete_db=delete_db in {"1", "true", "on", "yes"})
            domain = result.get("domain") or site_id
            if result.get("db_deleted"):
                ok = f"Deleted {domain}, its files, and database {result.get('db_name')}."
            else:
                ok = f"Deleted {domain} and its files."
                if existing.get("db"):
                    ok += " Linked database was kept."
        except Exception as e:
            error = str(e)
    return templates.TemplateResponse(request, 
        "sites.html",
        _admin_sites_ctx(request, error=error, ok=ok),
    )


@app.get("/databases", response_class=HTMLResponse)
async def databases_page(request: Request):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    features = load_features()
    if not features.get("mariadb") and not features.get("postgres"):
        return templates.TemplateResponse(request, 
            "module_disabled.html",
            ctx(request, module="Databases", reason="No SQL engine was selected during install."),
        )
    selected = selected_admin_user(request)
    return templates.TemplateResponse(request, 
        "databases.html",
        ctx(
            request,
            error=None,
            ok=None,
            created=None,
            database_list=databases.list_databases(selected),
            hosting_users=users.list_hosting_users(),
        ),
    )


@app.post("/databases")
async def databases_create(
    request: Request,
    engine: str = Form(...),
    prefix: str = Form("db"),
    username: str = Form(""),
):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    error = ok = None
    created = None
    try:
        owner = selected_admin_user(request) or username.strip()
        if not users.get_hosting_user(owner):
            raise ValueError("Choose a hosting user for this database")
        created = databases.create_database(engine, prefix=prefix)
        databases.register_database(created, owner)
        ok = "Database created"
    except Exception as e:
        error = str(e)
    return templates.TemplateResponse(request, 
        "databases.html",
        ctx(
            request,
            error=error,
            ok=ok,
            created=created,
            database_list=databases.list_databases(selected_admin_user(request)),
            hosting_users=users.list_hosting_users(),
        ),
    )


def _admin_mail_ctx(
    request: Request,
    selected_domain: str = "",
    error: str | None = None,
    ok: str | None = None,
    dkim_result: str | None = None,
) -> dict[str, Any]:
    selected_user = selected_admin_user(request)
    managed = (
        domains.list_domains_for_user(selected_user)
        if selected_user
        else domains.list_domains()
    )
    domain_names = [item["domain"] for item in managed]
    selected_domain = selected_domain.lower().strip()
    if selected_domain not in domain_names:
        selected_domain = domain_names[0] if domain_names else ""
    status = (
        mail.user_domain_warnings(selected_user, domain_names)
        if selected_user
        else mail.mail_status()
    )
    return ctx(
        request,
        managed_domains=managed,
        domains=domain_names,
        selected_domain=selected_domain,
        mail_status=status,
        guidance=mail.dns_guidance(selected_domain) if selected_domain else None,
        dkim_enabled=bool((mail.mail_config_dir() / "opendkim" / selected_domain).exists()) if selected_domain else False,
        mailboxes=mail.list_mailboxes_for_domains(domain_names),
        aliases=mail.list_aliases(domain_names),
        error=error,
        ok=ok,
        dkim_result=dkim_result,
    )


@app.get("/mail", response_class=HTMLResponse)
async def mail_page(request: Request):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    features = load_features()
    if not features.get("mail"):
        return templates.TemplateResponse(request, 
            "module_disabled.html",
            ctx(
                request,
                module="Mail",
                reason="Mail was not selected during install.",
            ),
        )
    return templates.TemplateResponse(request, 
        "mail.html",
        _admin_mail_ctx(request, request.query_params.get("domain") or ""),
    )


@app.post("/mail/mailbox")
async def mail_add_mailbox(
    request: Request,
    local_part: str = Form(...),
    domain: str = Form(...),
    password: str = Form(...),
):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    error = ok = None
    email = ""
    try:
        email = mail.mailbox_address(local_part, domain)
        selected = selected_admin_user(request)
        allowed = domains.domain_names_for_user(selected) if selected else [
            item["domain"] for item in domains.list_domains()
        ]
        if domain.strip().lower() not in allowed:
            raise ValueError("Mailbox domain is outside the selected account scope")
        owner_meta = domains.get_domain(domain)
        if not owner_meta:
            raise ValueError("Mailbox domain is not managed by an account")
        mail.add_mailbox(email, password, username=owner_meta["username"])
        path = mail.mailbox_storage_path(email.strip())
        ok = f"Mailbox {email} added"
        if path:
            ok += f" → {path}"
    except Exception as e:
        error = str(e)
    return templates.TemplateResponse(request, 
        "mail.html",
        _admin_mail_ctx(request, domain, error=error, ok=ok),
    )


@app.post("/mail/password")
async def mail_mailbox_password(
    request: Request, email: str = Form(...), password: str = Form(...)
):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    error = ok = None
    email = email.strip().lower()
    domain = email.split("@", 1)[1] if "@" in email else ""
    try:
        selected = selected_admin_user(request)
        allowed = domains.domain_names_for_user(selected) if selected else [
            item["domain"] for item in domains.list_domains()
        ]
        if domain not in allowed:
            raise ValueError("Mailbox domain is outside the selected account scope")
        mail.set_mailbox_password(email, password)
        ok = f"Password changed for {email}"
    except Exception as e:
        error = str(e)
    return templates.TemplateResponse(
        request, "mail.html", _admin_mail_ctx(request, domain, error=error, ok=ok)
    )


@app.post("/u/mail/password")
async def user_mail_mailbox_password(
    request: Request, email: str = Form(...), password: str = Form(...)
):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    try:
        mail.set_mailbox_password(email, password, username=gate["username"])
        request.session["u_mail_ok"] = f"Password changed for {email}"
    except Exception as e:  # noqa: BLE001
        request.session["u_mail_error"] = str(e)
    return RedirectResponse("/u/mail", status_code=303)


@app.post("/mail/delete")
async def mail_delete_mailbox(request: Request, email: str = Form(...)):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    error = ok = None
    domain = ""
    try:
        email = email.strip().lower()
        domain = email.split("@", 1)[1] if "@" in email else ""
        selected = selected_admin_user(request)
        allowed = domains.domain_names_for_user(selected) if selected else [
            item["domain"] for item in domains.list_domains()
        ]
        if domain not in allowed:
            raise ValueError("Mailbox domain is outside the selected account scope")
        mail.delete_mailbox(email)
        ok = f"Mailbox {email} deleted"
    except Exception as e:
        error = str(e)
    return templates.TemplateResponse(request, 
        "mail.html",
        _admin_mail_ctx(request, domain, error=error, ok=ok),
    )


@app.post("/mail/alias")
async def mail_alias(
    request: Request, alias: str = Form(...), target: str = Form(...), action: str = Form("add")
):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    error = ok = None
    alias = alias.strip().lower()
    domain = alias.split("@", 1)[1] if "@" in alias else ""
    try:
        selected = selected_admin_user(request)
        allowed = domains.domain_names_for_user(selected) if selected else [
            item["domain"] for item in domains.list_domains()
        ]
        if domain not in allowed:
            raise ValueError("Alias domain is outside the selected account scope")
        change = mail.delete_alias if action == "delete" else mail.add_alias
        await run_in_threadpool(change, alias, target)
        ok = f"Alias {alias} {'removed' if action == 'delete' else 'added'}"
    except Exception as e:  # noqa: BLE001
        error = str(e)
    return templates.TemplateResponse(
        request, "mail.html", _admin_mail_ctx(request, domain, error=error, ok=ok)
    )


@app.post("/mail/dkim")
async def mail_dkim(request: Request, domain: str = Form(...)):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    error = ok = None
    dkim_result = None
    try:
        selected = selected_admin_user(request)
        allowed = domains.domain_names_for_user(selected) if selected else [
            item["domain"] for item in domains.list_domains()
        ]
        domain = domain.strip().lower()
        if domain not in allowed:
            raise ValueError("DKIM domain is outside the selected account scope")
        dkim_result = mail.enable_dkim(domain)
        ok = "DKIM enabled — publish the TXT record below"
    except Exception as e:
        error = str(e)
    return templates.TemplateResponse(request, 
        "mail.html",
        _admin_mail_ctx(
            request,
            domain.strip(),
            error=error,
            ok=ok,
            dkim_result=dkim_result,
        ),
    )


@app.post("/mail/dismiss/{key}")
async def mail_dismiss(request: Request, key: str):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    mail.dismiss_warning(key)
    return RedirectResponse("/mail", status_code=303)


@app.post("/mail/webmail-sso")
async def mail_webmail_sso(request: Request, email: str = Form(...)):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    email = email.strip().lower()
    selected = selected_admin_user(request)
    allowed = domains.domain_names_for_user(selected) if selected else [
        item["domain"] for item in domains.list_domains()
    ]
    domain = email.split("@", 1)[1] if "@" in email else ""
    try:
        if "@" not in email:
            raise ValueError("Invalid mailbox address")
        if domain not in {d.lower() for d in allowed}:
            raise ValueError("Mailbox is outside the selected account scope")
        known = {m.lower() for m in mail.list_mailboxes_for_domains(allowed)}
        if email not in known:
            raise ValueError("Unknown mailbox")
        return RedirectResponse(webmail_sso.webmail_sso_url(email), status_code=303)
    except Exception as e:
        return templates.TemplateResponse(request, 
            "mail.html",
            _admin_mail_ctx(request, domain, error=str(e)),
        )


@app.post("/warnings/dismiss/{key}")
async def warn_dismiss(request: Request, key: str):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    mail.dismiss_warning(key)
    return RedirectResponse("/", status_code=303)


@app.get("/plugins", response_class=HTMLResponse)
async def plugins_page(request: Request):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    hosting = users.list_hosting_users()
    plugin_user = (
        selected_admin_user(request)
        or request.query_params.get("user")
        or (hosting[0]["username"] if hosting else "")
    )
    plugin_list = plugins.list_plugins(plugin_user) if plugin_user else []
    return templates.TemplateResponse(request, 
        "plugins.html",
        ctx(
            request,
            hosting_users=hosting,
            plugin_user=plugin_user,
            plugin_list=plugin_list,
            error=None,
            ok=None,
            output=None,
        ),
    )


@app.post("/plugins/install")
async def plugins_install(
    request: Request,
    username: str = Form(...),
    name: str = Form(...),
):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    error = ok = None
    try:
        plugins.install_plugin_stub(username, name.strip())
        ok = f"Plugin {name} installed under home jail"
    except Exception as e:
        error = str(e)
    return templates.TemplateResponse(request, 
        "plugins.html",
        ctx(
            request,
            hosting_users=users.list_hosting_users(),
            plugin_user=username,
            plugin_list=plugins.list_plugins(username),
            error=error,
            ok=ok,
            output=None,
        ),
    )


@app.post("/plugins/run")
async def plugins_run(
    request: Request,
    username: str = Form(...),
    name: str = Form(...),
):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    error = ok = None
    output = None
    try:
        output = plugins.run_plugin(username, name.strip())
        ok = "Plugin finished"
    except Exception as e:
        error = str(e)
    return templates.TemplateResponse(request, 
        "plugins.html",
        ctx(
            request,
            hosting_users=users.list_hosting_users(),
            plugin_user=username,
            plugin_list=plugins.list_plugins(username),
            error=error,
            ok=ok,
            output=output,
        ),
    )


def _settings_ctx(
    request: Request,
    *,
    error: str | None = None,
    ok: str | None = None,
    dns_report: dict[str, Any] | None = None,
    dns_failed: bool = False,
    security_actions: list[dict[str, str]] | None = None,
    totp_pending: dict[str, str] | None = None,
) -> dict[str, Any]:
    features = load_features()
    pdns_ok = True
    if features.get("dns"):
        pdns_ok = dns.pdns_reachable()
    domain_names = [item["domain"] for item in domains.list_domains()]
    security_audit = (
        mail.mail_security_audit(domain_names)
        if features.get("mail") and domain_names
        else []
    )
    bcfg = backups.load_config()
    return ctx(
        request,
        error=error,
        ok=ok,
        pdns_ok=pdns_ok,
        dns_report=dns_report,
        dns_failed=dns_failed,
        security_audit=security_audit,
        security_actions=security_actions or [],
        backup_config=bcfg,
        backup_status=backups.load_status(),
        backup_archives=backups.list_archives(bcfg["local_dir"])[:8],
        smarthost=mail.load_smarthost() if features.get("mail") else {"enabled": False},
        totp_enabled=auth_mod.admin_totp_enabled(),
        totp_pending=totp_pending or request.session.get("totp_pending"),
    )


@app.get("/import", response_class=HTMLResponse)
async def import_page(request: Request, job: str = ""):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    current = None
    if re.fullmatch(r"[0-9a-f]{16}", job):
        current = deploy_jobs.get_job(job)
    if current and current.get("kind") != "virtualmin_import":
        current = None
    return templates.TemplateResponse(request,
        "import.html",
        ctx(
            request,
            archives=virtualmin_import.list_archives(),
            folder=str(virtualmin_import.imports_dir()),
            public_key=await run_in_threadpool(virtualmin_remote.public_key),
            server=virtualmin_remote.server(),
            job=current,
            error=request.session.pop("import_error", None),
        ),
    )


def _start_import(
    request: Request, name: str, fetch, password: str, **options: Any
) -> RedirectResponse:
    try:
        if len(password) < 10:
            raise ValueError("The password needs at least 10 characters")
        if deploy_jobs.latest_active("virtualmin_import"):
            raise ValueError("Another import is still running")
    except ValueError as exc:
        request.session["import_error"] = str(exc)
        return RedirectResponse("/import", status_code=303)
    job = deploy_jobs.create_job("virtualmin_import", {"archive": name})

    def work(progress: deploy_jobs.ProgressFn) -> dict[str, Any]:
        path = fetch(progress)
        result = virtualmin_import.run_import(
            path, password=password, progress=progress, **options
        )
        # The password is not kept in the job file.
        result.pop("panel_password", None)
        return result

    deploy_jobs.run_in_background(job["id"], work)
    return RedirectResponse(f"/import?job={job['id']}", status_code=303)


@app.post("/import")
async def import_start(
    request: Request, archive: str = Form(...), password: str = Form(...),
    copy_dns: str = Form(""), old_ip: str = Form(""),
):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    try:
        path = virtualmin_import.archive_path(archive)
    except ValueError as exc:
        request.session["import_error"] = str(exc)
        return RedirectResponse("/import", status_code=303)
    return _start_import(
        request, path.name, lambda _progress: path, password,
        copy_dns=copy_dns == "on", old_ip=old_ip,
    )


@app.post("/import/connect")
async def import_connect(request: Request, host: str = Form(...), port: int = Form(22)):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    try:
        await run_in_threadpool(virtualmin_remote.connect, host, port)
    except (ValueError, OSError) as exc:
        request.session["import_error"] = str(exc)
    return RedirectResponse("/import", status_code=303)


@app.post("/import/disconnect")
async def import_disconnect(request: Request):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    virtualmin_remote.disconnect()
    return RedirectResponse("/import", status_code=303)


@app.post("/import/remote")
async def import_remote(
    request: Request, domain: str = Form(...), password: str = Form(...),
    copy_dns: str = Form(""), old_ip: str = Form(""),
):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    host = str(virtualmin_remote.server().get("host") or "")

    def fetch(progress: deploy_jobs.ProgressFn) -> Path:
        progress(f"Backing up {domain} on the old server…", 2)
        return virtualmin_remote.fetch(domain)

    # A server reached by IP address tells us which address to replace.
    return _start_import(
        request, domain, fetch, password, copy_dns=copy_dns == "on",
        old_ip=old_ip or host,
    )


@app.post("/import/upload")
async def import_upload(request: Request, name: str, offset: int = 0, last: int = 0):
    """Raw file pieces; the CSRF token travels in a header, so nothing is buffered twice."""
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    data = bytearray()
    async for chunk in request.stream():
        data.extend(chunk)
        if len(data) > virtualmin_remote.MAX_CHUNK:
            return JSONResponse({"error": "Upload piece is too large"}, status_code=413)
    try:
        await run_in_threadpool(virtualmin_remote.save_chunk, name, offset, bytes(data), bool(last))
    except (ValueError, OSError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse({"ok": True})


@app.get("/settings", response_class=HTMLResponse)
async def settings_page(request: Request):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    return templates.TemplateResponse(request, 
        "settings.html",
        _settings_ctx(request),
    )


@app.post("/settings/mail-security", response_class=HTMLResponse)
async def settings_mail_security(
    request: Request,
    enable_spf: str = Form(""),
    enable_dkim: str = Form(""),
    enable_dmarc: str = Form(""),
    dmarc_policy: str = Form("quarantine"),
):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    features = load_features()
    spf = enable_spf == "on"
    dkim_enabled = enable_dkim == "on"
    dmarc = enable_dmarc == "on"
    dmarc_policy = dmarc_policy.strip().lower()
    if dmarc_policy not in {"none", "quarantine", "reject"}:
        dmarc_policy = "quarantine"
    features["mail_security_spf"] = spf
    features["mail_security_dkim"] = dkim_enabled
    features["mail_security_dmarc"] = dmarc
    features["mail_dmarc_policy"] = dmarc_policy
    save_features(features)

    error = None
    actions: list[dict[str, str]] = []
    try:
        domain_names = [item["domain"] for item in domains.list_domains()]
        actions = mail.configure_mail_security(
            domain_names,
            spf=spf,
            dkim=dkim_enabled,
            dmarc=dmarc,
            dmarc_policy=dmarc_policy,
        )
        ok = f"Mail authentication checked for {len(domain_names)} domain(s)."
    except Exception as exc:
        error = str(exc)
        ok = None
    return templates.TemplateResponse(request, 
        "settings.html",
        _settings_ctx(
            request,
            error=error,
            ok=ok,
            security_actions=actions,
        ),
    )


def _nameservers_page(request: Request, **extra: Any):
    from .services import dns as dns_svc
    from .services import dns_cluster

    features = load_features()
    error = extra.pop("error", None)
    pdns_ok = dns_svc.pdns_reachable()
    rows = dns_svc.attach_nameserver_status(domains.list_domains()) if pdns_ok else []
    servers = []
    if pdns_ok:
        servers = [dns_cluster.secondary_status(ip) for ip in dns_cluster.secondaries()]
    host = features.get("hostname") or request.url.hostname
    return templates.TemplateResponse(request, "nameservers.html", ctx(
        request, error=error, pdns_ok=pdns_ok, domain_rows=rows, servers=servers,
        setup_command=(
            f"curl -fsSL https://{host}/secondary-dns.sh | sudo bash -s -- "
            f"--primary {features.get('public_ip')}"
        ),
        **extra,
    ))


@app.get("/nameservers", response_class=HTMLResponse)
async def nameservers_page(request: Request, ok: str = ""):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    if not load_features().get("dns"):
        return RedirectResponse("/", status_code=303)
    messages = {
        "added": "Secondary added. Run the command below on that server.",
        "removed": "Secondary removed.",
    }
    return _nameservers_page(request, ok=messages.get(ok))


@app.get("/secondary-dns.sh")
async def secondary_dns_script():
    """The installer a second server downloads. It holds no secrets."""
    script = Path(__file__).resolve().parents[2] / "scripts" / "secondary-dns.sh"
    return PlainTextResponse(script.read_text())


def _change_request(form: Any) -> dict[str, Any]:
    """Proposed settings from either the nameserver form or the server-move form."""
    from .services import dns_cluster

    if form.get("action") == "move":
        return dns_cluster.move_server_features(form.get("new_ip", ""))
    return dns_cluster.proposed_features(
        extra=list(zip(form.getlist("extra_hostname"), form.getlist("extra_ip"), strict=False)),
        **{k: form.get(k, "") for k in ("ns1_hostname", "ns2_hostname", "ns1_ip", "ns2_ip")},
    )


@app.post("/nameservers/preview", response_class=HTMLResponse)
async def nameservers_preview(request: Request):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    from .services import dns_cluster

    form = await request.form()
    try:
        new = _change_request(form)
        changes = dns_cluster.plan_changes(load_features(), new)
        silent = dns_cluster.unanswered_nameservers(new)
    except Exception as exc:  # noqa: BLE001
        return _nameservers_page(request, error=str(exc))
    return _nameservers_page(
        request, preview={"form": [(k, v) for k, v in form.multi_items() if k != "csrf_token"], "changes": changes, "silent": silent, "new": new}
    )


@app.post("/nameservers/apply", response_class=HTMLResponse)
async def nameservers_apply(request: Request):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    from .services import dns_cluster

    form = await request.form()
    try:
        new = _change_request(form)
        if dns_cluster.unanswered_nameservers(new) and form.get("force") != "on":
            raise ValueError("A nameserver IP does not answer yet. Tick the box to save anyway.")
        count, backup = dns_cluster.apply_changes(new)
    except Exception as exc:  # noqa: BLE001
        return _nameservers_page(request, error=str(exc))
    return _nameservers_page(
        request, ok=f"Saved. {count} record set(s) updated. Backup of the old zones: {backup}"
    )


@app.post("/nameservers/secondary", response_class=HTMLResponse)
async def nameservers_secondary(request: Request, ip: str = Form(""), remove: str = Form("")):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    from .services import dns_cluster

    try:
        if remove:
            dns_cluster.remove_secondary(remove)
        else:
            dns_cluster.add_secondary(ip)
    except Exception as exc:  # noqa: BLE001
        return _nameservers_page(request, error=str(exc))
    return RedirectResponse(f"/nameservers?ok={'removed' if remove else 'added'}", status_code=303)


@app.post("/nameservers/debug", response_class=HTMLResponse)
async def settings_dns_debug(request: Request, domain: str = Form("")):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    from .services import dns as dns_svc

    report = None
    error = None
    dns_failed = False
    try:
        report = dns_svc.diagnose_ns_acceptance(domain.strip() or None)
        dns_failed = any(c["critical"] and not c["pass"] for c in report.get("checks", []))
    except Exception as exc:  # noqa: BLE001
        error = str(exc)
    return _nameservers_page(request, error=error, dns_report=report, dns_failed=dns_failed)


@app.get("/admin/antivirus", response_class=HTMLResponse)
async def admin_antivirus(request: Request):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    av_status = antivirus.get_clamav_status()
    scans = antivirus.list_scans()
    quarantine = antivirus.list_quarantine()
    return templates.TemplateResponse(request, 
        "admin/antivirus.html",
        ctx(
            request,
            av_status=av_status,
            scans=scans,
            quarantine=quarantine,
            ok=request.session.pop("av_ok", None),
            error=request.session.pop("av_error", None),
        ),
    )


@app.post("/admin/antivirus/enable")
async def admin_antivirus_enable(request: Request):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    try:
        status = antivirus.set_clamav_enabled(True)
        if status.get("running"):
            request.session["av_ok"] = "ClamAV is enabled and running"
        else:
            request.session["av_error"] = "ClamAV enable finished but the daemon is still stopped"
    except Exception as exc:
        request.session["av_error"] = str(exc)
    return RedirectResponse("/admin/antivirus", status_code=303)


@app.post("/admin/antivirus/disable")
async def admin_antivirus_disable(request: Request):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    try:
        antivirus.set_clamav_enabled(False)
        request.session["av_ok"] = "ClamAV is disabled"
    except Exception as exc:
        request.session["av_error"] = str(exc)
    return RedirectResponse("/admin/antivirus", status_code=303)


@app.post("/admin/antivirus/schedule")
async def admin_antivirus_schedule(request: Request):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    form = await request.form()
    payload = antivirus.schedule_from_form({str(k): str(v) for k, v in form.items()})
    try:
        result = antivirus.update_schedule(payload["quick"], payload["full"])
        if result.get("ok"):
            request.session["av_ok"] = "Scan schedule saved"
        else:
            request.session["av_error"] = result.get("error") or "Could not apply schedule"
    except Exception as exc:
        request.session["av_error"] = str(exc)
    return RedirectResponse("/admin/antivirus", status_code=303)


@app.post("/admin/antivirus/start-scan")
async def admin_antivirus_start_scan(request: Request, scan_type: str = Form("quick")):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    result = antivirus.start_scan(scan_type=scan_type)
    request.session["av_ok"] = f"Scan finished: {result['scan_id']}"
    return RedirectResponse("/admin/antivirus", status_code=303)


@app.get("/admin/antivirus/scan/{scan_id}", response_class=HTMLResponse)
async def admin_antivirus_scan_detail(request: Request, scan_id: str):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    details = antivirus.get_scan_details(scan_id)
    if not details:
        request.session["av_error"] = "Scan not found"
        return RedirectResponse("/admin/antivirus", status_code=303)
    infected = details.get("infected") or []
    return templates.TemplateResponse(request, 
        "admin/antivirus_scan.html",
        ctx(request, details=details, infected=infected),
    )


@app.post("/admin/antivirus/quarantine/delete")
async def admin_antivirus_delete_quarantine(request: Request, filename: str = Form("")):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    result = antivirus.delete_quarantined_file(filename)
    if result.get("error"):
        request.session["av_error"] = result["error"]
    else:
        request.session["av_ok"] = f"Deleted: {filename}"
    return RedirectResponse("/admin/antivirus", status_code=303)


# ── Email Spam Filter routes ───────────────────────────────────────────────


@app.get("/admin/spam", response_class=HTMLResponse)
async def admin_spam(request: Request):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    if not load_features().get("mail"):
        return templates.TemplateResponse(
            request,
            "module_disabled.html",
            ctx(request, module="Spam filter", reason="Mail was not selected during install."),
        )
    spam_status = spam.get_rspamd_status()
    settings = spam.get_spam_settings()
    whitelist = spam.get_whitelist()
    stats = spam.get_spam_stats()
    spam_log = spam.get_spam_log(limit=100)
    return templates.TemplateResponse(request, 
        "admin/spam.html",
        ctx(
            request,
            spam_status=spam_status,
            settings=settings,
            whitelist=whitelist,
            stats=stats,
            spam_log=spam_log,
            ok=request.session.pop("spam_ok", None),
            error=request.session.pop("spam_error", None),
        ),
    )


@app.post("/admin/spam/settings")
async def admin_spam_settings(request: Request):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    form_data = await request.form()
    settings = {
        "enable_spam_filtering": "enable_spam_filtering" in form_data,
        "spam_threshold": float(form_data.get("spam_threshold", 6.0)),
        "greylist_enabled": "greylist_enabled" in form_data,
        "dkim_verification": "dkim_verification" in form_data,
        "spf_check": "spf_check" in form_data,
    }
    result = spam.update_spam_settings(settings)
    if result.get("error"):
        request.session["spam_error"] = result["error"]
    else:
        request.session["spam_ok"] = "Spam filter settings updated"
    return RedirectResponse("/admin/spam", status_code=303)


@app.post("/admin/spam/whitelist/add")
async def admin_spam_whitelist_add(request: Request, email: str = Form("")):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    email = email.strip().lower()
    spam.add_to_whitelist(email)
    request.session["spam_ok"] = f"Added to whitelist: {email}"
    return RedirectResponse("/admin/spam", status_code=303)


@app.post("/admin/spam/whitelist/remove")
async def admin_spam_whitelist_remove(request: Request, email: str = Form("")):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    email = email.strip().lower()
    spam.remove_from_whitelist(email)
    request.session["spam_ok"] = f"Removed from whitelist: {email}"
    return RedirectResponse("/admin/spam", status_code=303)


# ── Hosting user routes (/u) ───────────────────────────────────────────


@app.get("/u/", response_class=HTMLResponse)
async def user_dashboard(request: Request):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    my_sites = sites.list_sites_for_user(username)
    domains_list = sites.user_domains(username)
    warnings = mail.user_domain_warnings(username, domains_list)
    quota = plans.user_quota_view(username)
    security_audit = []
    if load_features().get("mail") and domains_list:
        security_audit = mail.mail_security_audit(domains_list)
    flash_ok = request.session.pop("u_dash_ok", None)
    flash_error = request.session.pop("u_dash_error", None)
    flash_actions = request.session.pop("u_dash_actions", None)
    return templates.TemplateResponse(request, 
        "user/dashboard.html",
        ctx(
            request,
            site_list=my_sites,
            domains=domains_list,
            domain_warnings=warnings,
            quota=quota,
            security_audit=security_audit,
            flash_ok=flash_ok,
            flash_error=flash_error,
            flash_actions=flash_actions,
        ),
    )


@app.post("/u/mail/security")
async def user_mail_security_enable(
    request: Request,
    domain: str = Form(...),
    enable_spf: str = Form("on"),
    enable_dkim: str = Form("on"),
    enable_dmarc: str = Form("on"),
):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    if not load_features().get("mail"):
        request.session["u_dash_error"] = "Mail is not installed"
        return RedirectResponse("/u/", status_code=303)
    try:
        name = domains.normalize_domain(domain)
    except ValueError as exc:
        request.session["u_dash_error"] = str(exc)
        return RedirectResponse("/u/", status_code=303)
    if name not in sites.user_domains(username):
        request.session["u_dash_error"] = "That domain is not assigned to your account"
        return RedirectResponse("/u/", status_code=303)
    features = load_features()
    dmarc_policy = str(features.get("mail_dmarc_policy") or "quarantine")
    try:
        actions = mail.configure_mail_security(
            [name],
            spf=enable_spf == "on",
            dkim=enable_dkim == "on",
            dmarc=enable_dmarc == "on",
            dmarc_policy=dmarc_policy,
        )
        request.session["u_dash_ok"] = f"Mail security updated for {name}"
        request.session["u_dash_actions"] = actions
    except Exception as exc:
        request.session["u_dash_error"] = str(exc)
    return RedirectResponse("/u/", status_code=303)


@app.post("/u/warnings/dismiss/{key:path}")
async def user_warn_dismiss(request: Request, key: str):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    # Only allow dismissing keys that belong to this user's domains
    domains = sites.user_domains(username)
    allowed = False
    for d in domains:
        if key.startswith(f"{d}:"):
            allowed = True
            break
    if allowed:
        mail.dismiss_warning(key, username=username)
    return RedirectResponse("/u/", status_code=303)


@app.get("/u/domains", response_class=HTMLResponse)
async def user_domains_page(request: Request):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    domain_list = _enrich_domain_list(
        domains.list_domains_for_user(gate["username"])
    )
    flash_ok = request.session.pop("u_domains_ok", None)
    flash_error = request.session.pop("u_domains_error", None)
    return templates.TemplateResponse(request, 
        "user/domains.html",
        ctx(
            request,
            domain_list=domain_list,
            error=flash_error,
            ok=flash_ok,
            **_domain_records_ctx(
                domain_list,
                request.query_params.get("domain") or "",
            ),
        ),
    )


@app.post("/u/domains", response_class=HTMLResponse)
async def user_domains_create(request: Request, domain: str = Form(...)):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    error = ok = None
    try:
        meta = domains.add_domain(domain, username)
        ok = f"Domain {meta['domain']} added"
        if meta.get("dns_error"):
            ok += f" (DNS warning: {meta['dns_error']})"
    except Exception as exc:
        error = str(exc)
    domain_list = _enrich_domain_list(domains.list_domains_for_user(username))
    return templates.TemplateResponse(request, 
        "user/domains.html",
        ctx(
            request,
            domain_list=domain_list,
            error=error,
            ok=ok,
            **_domain_records_ctx(domain_list, meta["domain"] if ok else domain),
        ),
    )


@app.post("/u/domains/{domain_name}/delete")
async def user_domains_delete(request: Request, domain_name: str):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    meta = domains.get_domain(domain_name)
    if meta and meta.get("username") == gate["username"]:
        try:
            domains.delete_domain(domain_name)
        except ValueError:
            return RedirectResponse("/u/domains?delete=blocked", status_code=303)
    return RedirectResponse("/u/domains", status_code=303)


def _user_domain_allowed(username: str, domain_name: str) -> str:
    name = domains.normalize_domain(domain_name)
    meta = domains.get_domain(name)
    if not meta or meta.get("username") != username:
        raise ValueError(f"Unknown domain: {name}")
    return name


def _u_domains_record_redirect(request: Request, domain: str, *, ok: str = "", error: str = ""):
    return _dns_record_action_response(request, domain, ok=ok, error=error, admin=False)


@app.post("/u/domains/{domain_name}/records")
async def user_domains_record_add(
    request: Request,
    domain_name: str,
    name: str = Form(""),
    rtype: str = Form(...),
    value: str = Form(...),
    ttl: str = Form("3600"),
):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    try:
        domain = _user_domain_allowed(gate["username"], domain_name)
        row = dns.add_zone_record(domain, name, rtype, value, ttl=int(ttl or 3600))
        return _u_domains_record_redirect(
            request,
            domain,
            ok=f"Added {row['type']} {row['name']} → {row['value']}",
        )
    except Exception as exc:  # noqa: BLE001
        try:
            domain = domains.normalize_domain(domain_name)
        except ValueError:
            domain = domain_name
        return _u_domains_record_redirect(request, domain, error=str(exc))


@app.post("/u/domains/{domain_name}/records/update")
async def user_domains_record_update(
    request: Request,
    domain_name: str,
    name: str = Form(...),
    rtype: str = Form(...),
    old_value: str = Form(...),
    value: str = Form(...),
    ttl: str = Form("3600"),
):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    try:
        domain = _user_domain_allowed(gate["username"], domain_name)
        row = dns.update_zone_record(
            domain,
            name,
            rtype,
            old_value,
            value,
            ttl=int(ttl or 3600),
        )
        return _u_domains_record_redirect(
            request,
            domain,
            ok=f"Updated {row['type']} {row['name']}",
        )
    except Exception as exc:  # noqa: BLE001
        try:
            domain = domains.normalize_domain(domain_name)
        except ValueError:
            domain = domain_name
        return _u_domains_record_redirect(request, domain, error=str(exc))


@app.post("/u/domains/{domain_name}/records/delete")
async def user_domains_record_delete(
    request: Request,
    domain_name: str,
    name: str = Form(...),
    rtype: str = Form(...),
    value: str = Form(...),
):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    try:
        domain = _user_domain_allowed(gate["username"], domain_name)
        dns.delete_zone_record(domain, name, rtype, value)
        return _u_domains_record_redirect(
            request,
            domain,
            ok=f"Deleted {rtype} {name}",
        )
    except Exception as exc:  # noqa: BLE001
        try:
            domain = domains.normalize_domain(domain_name)
        except ValueError:
            domain = domain_name
        return _u_domains_record_redirect(request, domain, error=str(exc))


@app.get("/u/sites", response_class=HTMLResponse)
async def user_sites(request: Request):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    return templates.TemplateResponse(request, 
        "user/sites.html",
        ctx(
            request,
            site_list=sites.list_sites_for_user(username),
            managed_domains=domains.list_domains_for_user(username),
            stack_list=stacks.list_stacks(),
            error=None,
            ok=None,
        ),
    )


@app.post("/u/sites")
async def user_sites_create(
    request: Request,
    managed_domain: str = Form(...),
    site_kind: str = Form("domain"),
    subdomain: str = Form(""),
    stack_id: str = Form(...),
    create_db: str = Form("auto"),
    version: str = Form(""),
    app_version: str = Form(""),
):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    error = ok = None
    try:
        domain = site_hostname(managed_domain, site_kind, subdomain)
        _deploy(username, domain, stack_id, create_db, version, app_version=app_version)
        ok = f"Deployed {domain} — open http://{domain.strip().lower()} (not :8080 / not bare IP)"
    except Exception as e:
        error = str(e)
    return templates.TemplateResponse(request, 
        "user/sites.html",
        ctx(
            request,
            site_list=sites.list_sites_for_user(username),
            managed_domains=domains.list_domains_for_user(username),
            stack_list=stacks.list_stacks(),
            error=error,
            ok=ok,
        ),
    )


@app.post("/api/u/sites/deploy")
async def api_user_sites_deploy(request: Request):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return {"error": "unauthorized"}
    username = gate["username"]
    form = await request.form()
    try:
        domain = site_hostname(
            str(form.get("managed_domain", "")),
            str(form.get("site_kind", "domain")),
            str(form.get("subdomain", "")),
        )
    except ValueError as exc:
        return {"error": str(exc)}
    stack_id = str(form.get("stack_id", "")).strip()
    create_db = str(form.get("create_db", "auto"))
    version = str(form.get("version", ""))
    app_version = str(form.get("app_version", ""))
    app_opts = {
        "wp_admin_user": str(form.get("wp_admin_user", "")).strip(),
        "wp_admin_password": str(form.get("wp_admin_password", "")).strip(),
        "wp_title": str(form.get("wp_title", "")).strip(),
        "wp_admin_email": str(form.get("wp_admin_email", "")).strip(),
        "app_name": str(form.get("app_name", "")).strip(),
    }
    if not domain or not stack_id:
        return {"error": "domain and stack_id are required"}

    job = deploy_jobs.create_job(
        "deploy_site",
        {"username": username, "domain": domain, "stack_id": stack_id},
    )

    def work(progress: deploy_jobs.ProgressFn) -> dict[str, Any]:
        return _deploy(
            username,
            domain,
            stack_id,
            create_db,
            version,
            progress=progress,
            app_opts=app_opts,
            app_version=app_version,
        )

    deploy_jobs.run_in_background(job["id"], work)
    return {"job_id": job["id"]}


def _site_settings_ctx(
    request: Request,
    site: dict,
    php_ini: str,
    error: str | None = None,
    ok: str | None = None,
) -> dict:
    stack = stacks.get_stack(site.get("stack") or "") or {}
    managed = domains.owner_for_hostname(site["domain"])
    mail_domain = managed["domain"] if managed else site["domain"]
    app_ver = site.get("app_version")
    if not app_ver and (site.get("stack") or "") == "wordpress":
        try:
            path = Path(site.get("path") or "")
            if path.is_dir():
                app_ver = sites._read_wp_version(path)
        except Exception:
            app_ver = None
    deploy_secret = str(site.get("deploy_secret") or "")
    if not deploy_secret:
        # Lazily create the secret so the webhook URL is visible on first view.
        try:
            deploy_secret = git_deploy.generate_deploy_secret()
            site = sites.update_site_meta(site["id"], deploy_secret=deploy_secret)
        except Exception:
            deploy_secret = ""
    webhook_url = (
        f"{connection_status(request)['url']}webhook/git/{site['id']}/{deploy_secret}"
        if deploy_secret
        else ""
    )
    return ctx(
        request,
        site=site,
        webhook_url=webhook_url,
        git_repo=str(site.get("git_repo") or ""),
        git_branch=str(site.get("git_branch") or "main"),
        guidance=mail.dns_guidance(site["domain"]),
        mail_guidance=mail.dns_guidance(mail_domain),
        mail_domain=mail_domain,
        php_ini=php_ini,
        env_text="\n".join(f"{k}={v}" for k, v in (site.get("env_vars") or {}).items()),
        cron_jobs=cron.list_jobs(site),
        stack_versions=stacks.stack_versions(stack),
        eol_runtime=stacks.eol_versions(stack)["runtime"],
        current_version=sites.site_display_version(site),
        app_version=app_ver,
        app_version_label=stack.get("app_version_label") or "App version",
        has_app_versions=bool(stacks.stack_app_versions(stack)),
        error=error,
        ok=ok,
    )


def _read_php_ini(username: str) -> str:
    try:
        return safefs.read_text(users.user_home(username) / "config" / "php.ini")
    except OSError:
        return ""


def _security_page(request: Request, username: str, **extra: Any):
    return templates.TemplateResponse(
        request,
        "user/security.html",
        ctx(request, enabled=auth_mod.user_totp_enabled(username), **extra),
    )


@app.get("/u/security", response_class=HTMLResponse)
async def user_security(request: Request):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    return _security_page(request, gate["username"])


@app.post("/u/security/{action}", response_class=HTMLResponse)
async def user_security_action(
    request: Request, action: str, code: str = Form(""), password: str = Form("")
):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    if action == "begin" and not auth_mod.user_totp_enabled(username):
        return _security_page(request, username, pending=auth_mod.begin_user_totp(username))
    if action == "confirm":
        if auth_mod.confirm_user_totp(username, code):
            return _security_page(request, username, ok="Two-factor login is on.")
        return _security_page(request, username, error="That code did not match. Start again.")
    if action == "disable":
        if not auth_mod.authenticate_hosting_user(username, password):
            return _security_page(request, username, error="Password incorrect")
        auth_mod.clear_user_totp(username)
        return _security_page(request, username, ok="Two-factor login is off.")
    return _security_page(request, username)


@app.get("/u/sites/{site_id}/settings", response_class=HTMLResponse)
async def user_site_settings(request: Request, site_id: str):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    site = sites.site_owned_by(site_id, username)
    if not site:
        return RedirectResponse("/u/sites", status_code=303)
    php_ini = ""
    php_ini = _read_php_ini(username)
    return templates.TemplateResponse(request, 
        "user/site_settings.html",
        _site_settings_ctx(request, site, php_ini),
    )


@app.post("/u/sites/{site_id}/settings")
async def user_site_settings_save(
    request: Request,
    site_id: str,
    php_ini: str = Form(""),
):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    site = sites.site_owned_by(site_id, username)
    if not site:
        return RedirectResponse("/u/sites", status_code=303)
    error = ok = None
    try:
        php_path = users.user_home(username) / "config" / "php.ini"
        users.harden_home(username)
        safefs.write_text(php_path, php_ini, owner=users.owner_ids(username))
        ok = "Settings saved"
    except Exception as e:
        error = str(e)
    return templates.TemplateResponse(request, 
        "user/site_settings.html",
        _site_settings_ctx(request, site, php_ini, error=error, ok=ok),
    )


@app.post("/u/sites/{site_id}/env")
async def user_site_env(request: Request, site_id: str, env_vars: str = Form("")):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    if not sites.site_owned_by(site_id, gate["username"]):
        return RedirectResponse("/u/sites", status_code=303)
    try:
        await run_in_threadpool(sites.set_env_vars, site_id, env_vars)
        request.session["u_site_ok"] = "Variables saved and the container recreated"
    except Exception as exc:  # noqa: BLE001
        request.session["u_site_error"] = str(exc)
    return RedirectResponse(f"/u/sites/{site_id}/settings", status_code=303)


@app.post("/u/sites/{site_id}/cron")
async def user_site_cron_add(
    request: Request, site_id: str, schedule: str = Form(""), command: str = Form("")
):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    if not sites.site_owned_by(site_id, gate["username"]):
        return RedirectResponse("/u/sites", status_code=303)
    try:
        cron.add_job(site_id, schedule, command)
        request.session["u_site_ok"] = "Scheduled task added"
    except Exception as exc:  # noqa: BLE001
        request.session["u_site_error"] = str(exc)
    return RedirectResponse(f"/u/sites/{site_id}/settings", status_code=303)


@app.post("/u/sites/{site_id}/cron/{job_id}/delete")
async def user_site_cron_delete(request: Request, site_id: str, job_id: str):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    if not sites.site_owned_by(site_id, gate["username"]):
        return RedirectResponse("/u/sites", status_code=303)
    try:
        cron.delete_job(site_id, job_id)
        request.session["u_site_ok"] = "Scheduled task removed"
    except Exception as exc:  # noqa: BLE001
        request.session["u_site_error"] = str(exc)
    return RedirectResponse(f"/u/sites/{site_id}/settings", status_code=303)


@app.post("/u/sites/{site_id}/deploy-settings")
async def user_site_deploy_settings(
    request: Request,
    site_id: str,
    git_repo: str = Form(""),
    git_branch: str = Form("main"),
    rotate_secret: str = Form(""),
):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    site = sites.site_owned_by(site_id, username)
    if not site:
        return RedirectResponse("/u/sites", status_code=303)
    error = ok = None
    try:
        fields: dict[str, Any] = {}
        repo = git_repo.strip()
        if repo:
            git_deploy.validate_repo_url(repo)
        fields["git_repo"] = repo
        fields["git_branch"] = git_deploy.validate_branch(git_branch.strip() or "main")
        if rotate_secret == "1" or not site.get("deploy_secret"):
            fields["deploy_secret"] = git_deploy.generate_deploy_secret()
        site = sites.update_site_meta(site_id, **fields)
        ok = "Deploy settings saved"
    except Exception as e:
        error = str(e)
    php_ini = ""
    php_ini = _read_php_ini(username)
    return templates.TemplateResponse(request, 
        "user/site_settings.html",
        _site_settings_ctx(request, site, php_ini, error=error, ok=ok),
    )


@app.post("/u/sites/{site_id}/version")
async def user_site_version_change(
    request: Request,
    site_id: str,
    version: str = Form(...),
):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    site = sites.site_owned_by(site_id, username)
    if not site:
        return RedirectResponse("/u/sites", status_code=303)
    php_ini = ""
    php_ini = _read_php_ini(username)
    error = ok = None
    try:
        site = sites.change_site_version(site_id, version.strip())
        ok = f"Runtime switched to {site.get('version')} (files and database kept)"
    except Exception as e:
        error = str(e)
        site = sites.site_owned_by(site_id, username) or site
    return templates.TemplateResponse(request, 
        "user/site_settings.html",
        _site_settings_ctx(request, site, php_ini, error=error, ok=ok),
    )


@app.get("/u/sites/{site_id}/logs", response_class=HTMLResponse)
async def user_site_logs(request: Request, site_id: str):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    site = sites.site_owned_by(site_id, username)
    if not site:
        return RedirectResponse("/u/sites", status_code=303)
    error = None
    logs_data = {}
    try:
        logs_data = site_logs.get_site_logs(site_id, username, tail=500)
    except Exception as exc:  # noqa: BLE001
        error = str(exc)
    return templates.TemplateResponse(request, 
        "user/site_logs.html",
        ctx(
            request,
            site=site,
            logs_data=logs_data,
            error=error,
        ),
    )


@app.post("/u/sites/{site_id}/restart")
async def user_site_restart(request: Request, site_id: str):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    try:
        result = site_logs.restart_site_container(site_id, username)
        request.session["u_site_ok"] = result.get("message")
    except Exception as exc:  # noqa: BLE001
        request.session["u_site_error"] = str(exc)
    return RedirectResponse(f"/u/sites/{site_id}/settings", status_code=303)


@app.post("/u/sites/{site_id}/rebuild")
async def user_site_rebuild(request: Request, site_id: str):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    try:
        result = site_logs.rebuild_site_container(site_id, username)
        request.session["u_site_ok"] = result.get("message")
    except Exception as exc:  # noqa: BLE001
        request.session["u_site_error"] = str(exc)
    return RedirectResponse(f"/u/sites/{site_id}/settings", status_code=303)


@app.post("/u/sites/{site_id}/wp/cache-flush")
async def user_wp_cache_flush(request: Request, site_id: str):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    try:
        result = wp_actions.wp_cache_flush(site_id, username)
        if result["ok"]:
            request.session["u_site_ok"] = result.get("message", "Done")
        else:
            request.session["u_site_error"] = result.get("error")
    except Exception as exc:  # noqa: BLE001
        request.session["u_site_error"] = str(exc)
    return RedirectResponse(f"/u/sites/{site_id}/settings", status_code=303)


@app.post("/u/sites/{site_id}/wp/plugin-update")
async def user_wp_plugin_update(request: Request, site_id: str):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    try:
        result = wp_actions.wp_plugin_update_all(site_id, username)
        if result["ok"]:
            request.session["u_site_ok"] = result.get("message", "Plugins updated")
        else:
            request.session["u_site_error"] = result.get("error")
    except Exception as exc:  # noqa: BLE001
        request.session["u_site_error"] = str(exc)
    return RedirectResponse(f"/u/sites/{site_id}/settings", status_code=303)


@app.post("/u/sites/{site_id}/wp/theme-update")
async def user_wp_theme_update(request: Request, site_id: str):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    try:
        result = wp_actions.wp_theme_update_all(site_id, username)
        if result["ok"]:
            request.session["u_site_ok"] = result.get("message", "Themes updated")
        else:
            request.session["u_site_error"] = result.get("error")
    except Exception as exc:  # noqa: BLE001
        request.session["u_site_error"] = str(exc)
    return RedirectResponse(f"/u/sites/{site_id}/settings", status_code=303)


@app.post("/u/sites/{site_id}/wp/core-update")
async def user_wp_core_update(request: Request, site_id: str):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    try:
        result = wp_actions.wp_core_update(site_id, username)
        if result["ok"]:
            request.session["u_site_ok"] = result.get("message", "WordPress core updated")
        else:
            request.session["u_site_error"] = result.get("error")
    except Exception as exc:  # noqa: BLE001
        request.session["u_site_error"] = str(exc)
    return RedirectResponse(f"/u/sites/{site_id}/settings", status_code=303)


@app.post("/u/sites/{site_id}/wp/db-optimize")
async def user_wp_db_optimize(request: Request, site_id: str):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    try:
        result = wp_actions.wp_db_optimize(site_id, username)
        if result["ok"]:
            request.session["u_site_ok"] = result.get("message", "Database optimized")
        else:
            request.session["u_site_error"] = result.get("error")
    except Exception as exc:  # noqa: BLE001
        request.session["u_site_error"] = str(exc)
    return RedirectResponse(f"/u/sites/{site_id}/settings", status_code=303)


@app.post("/u/sites/{site_id}/delete")
async def user_sites_delete(
    request: Request,
    site_id: str,
    delete_db: str = Form(""),
):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    existing = sites.site_owned_by(site_id, username)
    error = None
    ok = None
    if existing:
        try:
            result = sites.delete_site(site_id, delete_db=delete_db in {"1", "true", "on", "yes"})
            domain = result.get("domain") or site_id
            if result.get("db_deleted"):
                ok = f"Deleted {domain}, its files, and database {result.get('db_name')}."
            else:
                ok = f"Deleted {domain} and its files."
                if existing.get("db"):
                    ok += " Linked database was kept."
        except Exception as e:
            error = str(e)
    features = load_features()
    return templates.TemplateResponse(request, 
        "user/sites.html",
        ctx(
            request,
            site_list=sites.list_sites_for_user(username),
            managed_domains=domains.list_domains_for_user(username),
            stack_list=stacks.list_stacks(),
            error=error,
            ok=ok,
            features=features,
        ),
    )


@app.get("/u/mail", response_class=HTMLResponse)
async def user_mail(request: Request):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    features = load_features()
    if not features.get("mail"):
        return templates.TemplateResponse(request, 
            "module_disabled.html",
            ctx(
                request,
                module="Mail",
                reason="Mail is not enabled on this server.",
            ),
        )
    domains = sites.user_domains(username)
    selected = request.query_params.get("domain") or (domains[0] if domains else "")
    if selected and selected not in domains:
        selected = domains[0] if domains else ""
    return templates.TemplateResponse(request, 
        "user/mail.html",
        ctx(
            request,
            domains=domains,
            selected_domain=selected,
            guidance=mail.dns_guidance(selected) if selected else None,
            mailboxes=mail.list_mailboxes_for_domains(domains),
            domain_warnings=mail.user_domain_warnings(username, domains),
            error=request.session.pop("u_mail_error", None),
            ok=request.session.pop("u_mail_ok", None),
            dkim_result=None,
        ),
    )


@app.post("/u/mail/mailbox")
async def user_mail_mailbox(
    request: Request,
    local_part: str = Form(...),
    domain: str = Form(...),
    password: str = Form(...),
):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    domains = sites.user_domains(username)
    email = ""
    error = ok = None
    try:
        email = mail.mailbox_address(local_part, domain)
        if not mail.email_domain_allowed(email.strip(), domains):
            raise ValueError(
                "Mailbox domain must match one of your domains: "
                + (", ".join(domains) if domains else "(none yet — create a site first)")
            )
        mail.add_mailbox(email.strip(), password, username=username)
        path = mail.mailbox_storage_path(email.strip())
        ok = f"Mailbox {email} added"
        if path:
            ok += f" → {path}"
    except Exception as e:
        error = str(e)
    selected = domain.strip().lower() if domain else (domains[0] if domains else "")
    return templates.TemplateResponse(request, 
        "user/mail.html",
        ctx(
            request,
            domains=domains,
            selected_domain=selected,
            guidance=mail.dns_guidance(selected) if selected else None,
            mailboxes=mail.list_mailboxes_for_domains(domains),
            domain_warnings=mail.user_domain_warnings(username, domains),
            error=error,
            ok=ok,
            dkim_result=None,
        ),
    )


@app.post("/u/mail/delete")
async def user_mail_delete(request: Request, email: str = Form(...)):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    domains_list = sites.user_domains(username)
    error = ok = None
    selected = domains_list[0] if domains_list else ""
    try:
        email = email.strip().lower()
        if "@" in email:
            selected = email.split("@", 1)[1]
        mail.delete_mailbox(email, username=username)
        ok = f"Mailbox {email} deleted"
    except Exception as e:
        error = str(e)
    return templates.TemplateResponse(request, 
        "user/mail.html",
        ctx(
            request,
            domains=domains_list,
            selected_domain=selected,
            guidance=mail.dns_guidance(selected) if selected else None,
            mailboxes=mail.list_mailboxes_for_domains(domains_list),
            domain_warnings=mail.user_domain_warnings(username, domains_list),
            error=error,
            ok=ok,
            dkim_result=None,
        ),
    )


@app.post("/u/mail/dkim")
async def user_mail_dkim(request: Request, domain: str = Form(...)):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    domains = sites.user_domains(username)
    domain = domain.strip().lower()
    error = ok = None
    dkim_result = None
    try:
        if domain not in {d.lower() for d in domains}:
            raise ValueError("You can only enable DKIM for your own domains")
        dkim_result = mail.enable_dkim(domain)
        ok = "DKIM enabled — publish the TXT record below"
    except Exception as e:
        error = str(e)
    return templates.TemplateResponse(request, 
        "user/mail.html",
        ctx(
            request,
            domains=domains,
            selected_domain=domain,
            guidance=mail.dns_guidance(domain),
            mailboxes=mail.list_mailboxes_for_domains(domains),
            domain_warnings=mail.user_domain_warnings(username, domains),
            error=error,
            ok=ok,
            dkim_result=dkim_result,
        ),
    )


@app.post("/u/mail/dismiss/{key:path}")
async def user_mail_dismiss(request: Request, key: str):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    domains = sites.user_domains(username)
    if any(key.startswith(f"{d}:") for d in domains):
        mail.dismiss_warning(key, username=username)
    return RedirectResponse("/u/mail", status_code=303)


@app.post("/u/mail/webmail-sso")
async def user_mail_webmail_sso(request: Request, email: str = Form(...)):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    user_domains = sites.user_domains(username)
    email = email.strip().lower()
    error = None
    selected = user_domains[0] if user_domains else ""
    try:
        if "@" not in email:
            raise ValueError("Invalid mailbox address")
        selected = email.split("@", 1)[1]
        if selected not in {d.lower() for d in user_domains}:
            raise ValueError("You can only open webmail for your own mailboxes")
        known = {m.lower() for m in mail.list_mailboxes_for_domains(user_domains)}
        if email not in known:
            raise ValueError("Unknown mailbox")
        return RedirectResponse(webmail_sso.webmail_sso_url(email), status_code=303)
    except Exception as e:
        error = str(e)
    return templates.TemplateResponse(request, 
        "user/mail.html",
        ctx(
            request,
            domains=user_domains,
            selected_domain=selected,
            guidance=mail.dns_guidance(selected) if selected else None,
            mailboxes=mail.list_mailboxes_for_domains(user_domains),
            domain_warnings=mail.user_domain_warnings(username, user_domains),
            error=error,
            ok=None,
            dkim_result=None,
        ),
    )


@app.get("/u/account", response_class=HTMLResponse)
async def user_account(request: Request):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    user = current_user(request)
    return templates.TemplateResponse(request, 
        "user/account.html",
        ctx(request, user=user, error=None, ok=None),
    )


@app.post("/u/account")
async def user_account_save(
    request: Request,
    current_password: str = Form(""),
    new_password: str = Form(""),
    confirm_password: str = Form(""),
):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    error = ok = None
    try:
        if new_password or confirm_password:
            if new_password != confirm_password:
                raise ValueError("New passwords do not match")
            if len(new_password) < 8:
                raise ValueError("Password must be at least 8 characters")
            if not current_password:
                raise ValueError("Current password required to set a new password")
            # Verify current password
            user_meta = users.get_hosting_user(username)
            if not user_meta:
                raise ValueError("User not found")
            if not users.verify_panel_password(user_meta, current_password):
                raise ValueError("Current password is incorrect")
            users.set_panel_password(username, new_password)
            ok = "Password updated successfully"
    except Exception as e:
        error = str(e)
    user = current_user(request)
    return templates.TemplateResponse(request, 
        "user/account.html",
        ctx(request, user=user, error=error, ok=ok),
    )


@app.get("/u/settings", response_class=HTMLResponse)
async def user_settings(request: Request):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    meta = users.get_hosting_user(gate["username"])
    return templates.TemplateResponse(request, 
        "user/settings.html",
        ctx(request, meta=meta, error=None, ok=None),
    )


@app.post("/u/settings")
async def user_settings_save(
    request: Request,
    display_name: str = Form(""),
    password: str = Form(""),
    password2: str = Form(""),
):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    error = ok = None
    try:
        meta = users.get_hosting_user(username)
        if not meta:
            raise ValueError("User not found")
        if display_name.strip():
            meta["display_name"] = display_name.strip()
            users.save_hosting_user(meta)
            request.session["user"]["display_name"] = meta["display_name"]
        if password:
            if password != password2:
                raise ValueError("Passwords do not match")
            if len(password) < 8:
                raise ValueError("Password must be at least 8 characters")
            users.set_panel_password(username, password)
        ok = "Settings updated"
    except Exception as e:
        error = str(e)
    meta = users.get_hosting_user(username)
    return templates.TemplateResponse(request, 
        "user/settings.html",
        ctx(request, meta=meta, error=error, ok=ok),
    )


@app.get("/u/plugins", response_class=HTMLResponse)
async def user_plugins(request: Request):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    return templates.TemplateResponse(request, 
        "user/plugins.html",
        ctx(
            request,
            plugin_list=plugins.list_plugins(username),
            error=None,
            ok=None,
            output=None,
        ),
    )


@app.post("/u/plugins/install")
async def user_plugins_install(request: Request, name: str = Form(...)):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    error = ok = None
    try:
        plugins.install_plugin_stub(username, name.strip())
        ok = f"Plugin {name} installed"
    except Exception as e:
        error = str(e)
    return templates.TemplateResponse(request, 
        "user/plugins.html",
        ctx(
            request,
            plugin_list=plugins.list_plugins(username),
            error=error,
            ok=ok,
            output=None,
        ),
    )


@app.post("/u/plugins/run")
async def user_plugins_run(request: Request, name: str = Form(...)):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    error = ok = None
    output = None
    try:
        output = plugins.run_plugin(username, name.strip())
        ok = "Plugin finished"
    except Exception as e:
        error = str(e)
    return templates.TemplateResponse(request, 
        "user/plugins.html",
        ctx(
            request,
            plugin_list=plugins.list_plugins(username),
            error=error,
            ok=ok,
            output=output,
        ),
    )




# ── Backups / smarthost / 2FA settings ─────────────────────────────────


@app.post("/settings/backup", response_class=HTMLResponse)
async def settings_backup_save(
    request: Request,
    schedule: str = Form("daily"),
    retention: str = Form("7"),
    local_dir: str = Form("/var/backups/mrmpanel"),
    offsite_rsync: str = Form(""),
    offsite_s3: str = Form(""),
):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    error = ok = None
    try:
        local = backups.validate_local_dir(local_dir)
        backups.save_config(
            {
                "schedule": schedule,
                "retention": int(retention or 7),
                "local_dir": local,
                "offsite_rsync": offsite_rsync,
                "offsite_s3": offsite_s3,
            }
        )
        ok = "Backup settings saved."
    except Exception as exc:  # noqa: BLE001
        error = str(exc)
    return templates.TemplateResponse(request, "settings.html", _settings_ctx(request, error=error, ok=ok))


@app.post("/settings/backup/run")
async def settings_backup_run(request: Request):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    try:
        result = backups.run_backup(scheduled=False)
        request.session["dash_ok"] = f"Backup OK: {result.get('archive')}"
    except Exception as exc:  # noqa: BLE001
        request.session["dash_error"] = str(exc)
    ref = request.headers.get("referer") or "/"
    if "/settings" in ref:
        return templates.TemplateResponse(request, 
            "settings.html",
            _settings_ctx(
                request,
                ok=request.session.pop("dash_ok", None),
                error=request.session.pop("dash_error", None),
            ),
        )
    return RedirectResponse("/", status_code=303)


@app.post("/settings/backup/verify", response_class=HTMLResponse)
async def settings_backup_verify(request: Request, path: str = Form(...)):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    error = ok = None
    try:
        detail = backups.verify_archive(path.strip())
        if detail.get("ok"):
            ok = f"Verified {path} ({detail.get('member_count')} members)."
        else:
            error = f"Verify failed: missing {detail.get('missing')}"
    except Exception as exc:  # noqa: BLE001
        error = str(exc)
    return templates.TemplateResponse(request, "settings.html", _settings_ctx(request, error=error, ok=ok))


@app.post("/settings/smarthost", response_class=HTMLResponse)
async def settings_smarthost_save(
    request: Request,
    enabled: str = Form(""),
    host: str = Form(""),
    port: str = Form("587"),
    username: str = Form(""),
    password: str = Form(""),
    tls: str = Form(""),
):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    error = ok = None
    try:
        mail.save_smarthost(
            enabled=enabled == "on",
            host=host,
            port=port,
            username=username,
            password=password,
            tls=tls == "on",
        )
        ok = "Smarthost settings saved; mail container restarted when mail is enabled."
    except Exception as exc:  # noqa: BLE001
        error = str(exc)
    return templates.TemplateResponse(request, "settings.html", _settings_ctx(request, error=error, ok=ok))


@app.post("/settings/totp/begin", response_class=HTMLResponse)
async def settings_totp_begin(request: Request):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    pending = auth_mod.begin_admin_totp_enroll()
    request.session["totp_pending"] = pending
    return templates.TemplateResponse(request, 
        "settings.html", _settings_ctx(request, totp_pending=pending, ok="Scan the URI, then confirm a code.")
    )


@app.post("/settings/totp/confirm", response_class=HTMLResponse)
async def settings_totp_confirm(request: Request, code: str = Form(...)):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    error = ok = None
    try:
        if auth_mod.confirm_admin_totp_enroll(code):
            request.session.pop("totp_pending", None)
            ok = "Admin 2FA enabled."
        else:
            error = "Invalid code; try again."
    except Exception as exc:  # noqa: BLE001
        error = str(exc)
    return templates.TemplateResponse(request, "settings.html", _settings_ctx(request, error=error, ok=ok))


@app.post("/settings/totp/disable", response_class=HTMLResponse)
async def settings_totp_disable(request: Request, password: str = Form(...)):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    error = ok = None
    try:
        auth_mod.disable_admin_totp(password)
        ok = "Admin 2FA disabled."
    except Exception as exc:  # noqa: BLE001
        error = str(exc)
    return templates.TemplateResponse(request, "settings.html", _settings_ctx(request, error=error, ok=ok))


# ── File manager ───────────────────────────────────────────────────────


def _files_owner(request: Request) -> str | RedirectResponse:
    user = current_user(request)
    if is_admin(user):
        owner = selected_admin_user(request) or ""
        if not owner:
            return RedirectResponse("/users", status_code=303)
        return owner
    if is_hosting_user(user):
        return str(user["username"])
    return RedirectResponse("/login", status_code=303)


@app.get("/files", response_class=HTMLResponse)
async def files_page(request: Request, path: str = ""):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    owner = _files_owner(request)
    if isinstance(owner, RedirectResponse):
        return owner
    error = None
    listing = {"rel": "", "entries": [], "parent": None}
    try:
        listing = files_svc.list_dir(owner, path)
    except Exception as exc:  # noqa: BLE001
        error = str(exc)
    return templates.TemplateResponse(request, 
        "files.html",
        ctx(request, owner=owner, listing=listing, files_base="/files", error=error, ok=None),
    )


@app.get("/files/edit", response_class=HTMLResponse)
async def files_edit_page(request: Request, path: str = ""):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    owner = _files_owner(request)
    if isinstance(owner, RedirectResponse):
        return owner
    error = None
    editor = {"rel": path, "content": ""}
    parent = ""
    try:
        editor = files_svc.read_text_file(owner, path)
        parent = str(Path(editor["rel"]).parent)
        if parent == ".":
            parent = ""
    except Exception as exc:  # noqa: BLE001
        error = str(exc)
    return templates.TemplateResponse(request, 
        "files_edit.html",
        ctx(
            request,
            owner=owner,
            editor=editor,
            parent=parent,
            files_base="/files",
            error=error,
            ok=None,
        ),
    )


@app.post("/files/save")
async def files_save(request: Request, path: str = Form(...), content: str = Form("")):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    owner = _files_owner(request)
    if isinstance(owner, RedirectResponse):
        return owner
    error = ok = None
    editor = {"rel": path, "content": content}
    try:
        files_svc.write_text_file(owner, path, content)
        editor = files_svc.read_text_file(owner, path)
        ok = "Saved."
    except Exception as exc:  # noqa: BLE001
        error = str(exc)
    parent = str(Path(path).parent)
    if parent == ".":
        parent = ""
    return templates.TemplateResponse(request, 
        "files_edit.html",
        ctx(request, owner=owner, editor=editor, parent=parent, files_base="/files", error=error, ok=ok),
    )


@app.post("/files/mkdir")
async def files_mkdir(request: Request, path: str = Form(""), name: str = Form(...)):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    owner = _files_owner(request)
    if isinstance(owner, RedirectResponse):
        return owner
    try:
        files_svc.mkdir(owner, path, name)
    except Exception as exc:  # noqa: BLE001
        listing = files_svc.list_dir(owner, path) if True else {}
        try:
            listing = files_svc.list_dir(owner, path)
        except Exception:
            listing = {"rel": path, "entries": [], "parent": None}
        return templates.TemplateResponse(request, 
            "files.html",
            ctx(request, owner=owner, listing=listing, files_base="/files", error=str(exc), ok=None),
        )
    return RedirectResponse(f"/files?path={path}", status_code=303)


@app.post("/files/upload")
async def files_upload(request: Request):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    owner = _files_owner(request)
    if isinstance(owner, RedirectResponse):
        return owner
    form = await request.form()
    path = str(form.get("path") or "")
    upload = form.get("file")
    try:
        if upload is None or not hasattr(upload, "read"):
            raise ValueError("No file uploaded")
        data = await upload.read()
        files_svc.upload_file(owner, path, getattr(upload, "filename", "upload.bin"), data)
    except Exception as exc:  # noqa: BLE001
        listing = {"rel": path, "entries": [], "parent": None}
        try:
            listing = files_svc.list_dir(owner, path)
        except Exception:
            pass
        return templates.TemplateResponse(request, 
            "files.html",
            ctx(request, owner=owner, listing=listing, files_base="/files", error=str(exc), ok=None),
        )
    return RedirectResponse(f"/files?path={path}", status_code=303)


@app.post("/files/delete")
async def files_delete(request: Request, path: str = Form(...)):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    owner = _files_owner(request)
    if isinstance(owner, RedirectResponse):
        return owner
    parent = str(Path(path).parent)
    if parent == ".":
        parent = ""
    try:
        files_svc.delete_path(owner, path)
    except Exception as exc:  # noqa: BLE001
        request.session["dash_error"] = str(exc)
    return RedirectResponse(f"/files?path={parent}", status_code=303)


@app.get("/u/files", response_class=HTMLResponse)
async def user_files_page(request: Request, path: str = ""):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    owner = current_user(request)["username"]
    error = None
    listing = {"rel": "", "entries": [], "parent": None}
    try:
        listing = files_svc.list_dir(owner, path)
    except Exception as exc:  # noqa: BLE001
        error = str(exc)
    return templates.TemplateResponse(request, 
        "files.html",
        ctx(request, owner=owner, listing=listing, files_base="/u/files", error=error, ok=None),
    )


@app.get("/u/files/edit", response_class=HTMLResponse)
async def user_files_edit(request: Request, path: str = ""):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    owner = current_user(request)["username"]
    error = None
    editor = {"rel": path, "content": ""}
    parent = ""
    try:
        editor = files_svc.read_text_file(owner, path)
        parent = str(Path(path).parent)
        if parent == ".":
            parent = ""
    except Exception as exc:  # noqa: BLE001
        error = str(exc)
    return templates.TemplateResponse(request, 
        "files_edit.html",
        ctx(request, owner=owner, editor=editor, parent=parent, files_base="/u/files", error=error, ok=None),
    )


@app.post("/u/files/save")
async def user_files_save(request: Request, path: str = Form(...), content: str = Form("")):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    owner = current_user(request)["username"]
    error = ok = None
    editor = {"rel": path, "content": content}
    try:
        files_svc.write_text_file(owner, path, content)
        editor = files_svc.read_text_file(owner, path)
        ok = "Saved."
    except Exception as exc:  # noqa: BLE001
        error = str(exc)
    parent = str(Path(path).parent)
    if parent == ".":
        parent = ""
    return templates.TemplateResponse(request, 
        "files_edit.html",
        ctx(request, owner=owner, editor=editor, parent=parent, files_base="/u/files", error=error, ok=ok),
    )


@app.post("/u/files/mkdir")
async def user_files_mkdir(request: Request, path: str = Form(""), name: str = Form(...)):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    owner = current_user(request)["username"]
    try:
        files_svc.mkdir(owner, path, name)
    except Exception as exc:  # noqa: BLE001
        listing = {"rel": path, "entries": [], "parent": None}
        try:
            listing = files_svc.list_dir(owner, path)
        except Exception:
            pass
        return templates.TemplateResponse(request, 
            "files.html",
            ctx(request, owner=owner, listing=listing, files_base="/u/files", error=str(exc), ok=None),
        )
    return RedirectResponse(f"/u/files?path={path}", status_code=303)


@app.post("/u/files/upload")
async def user_files_upload(request: Request):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    owner = current_user(request)["username"]
    form = await request.form()
    path = str(form.get("path") or "")
    upload = form.get("file")
    try:
        if upload is None or not hasattr(upload, "read"):
            raise ValueError("No file uploaded")
        data = await upload.read()
        files_svc.upload_file(owner, path, getattr(upload, "filename", "upload.bin"), data)
    except Exception as exc:  # noqa: BLE001
        listing = {"rel": path, "entries": [], "parent": None}
        try:
            listing = files_svc.list_dir(owner, path)
        except Exception:
            pass
        return templates.TemplateResponse(request, 
            "files.html",
            ctx(request, owner=owner, listing=listing, files_base="/u/files", error=str(exc), ok=None),
        )
    return RedirectResponse(f"/u/files?path={path}", status_code=303)


@app.post("/u/files/delete")
async def user_files_delete(request: Request, path: str = Form(...)):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    owner = current_user(request)["username"]
    parent = str(Path(path).parent)
    if parent == ".":
        parent = ""
    try:
        files_svc.delete_path(owner, path)
    except Exception:
        pass
    return RedirectResponse(f"/u/files?path={parent}", status_code=303)


# ── Adminer ────────────────────────────────────────────────────────────



# ── Site-scoped file manager ───────────────────────────────────────────


def _site_files_access(request: Request, site_id: str, *, admin: bool):
    """Return (site, owner, scope_rel, files_base, sites_back) or RedirectResponse."""
    if admin:
        gate = require_admin(request)
        if isinstance(gate, RedirectResponse):
            return gate
    else:
        gate = require_hosting_user(request)
        if isinstance(gate, RedirectResponse):
            return gate
    site = sites.get_site(site_id)
    if not site:
        return RedirectResponse("/sites" if admin else "/u/sites", status_code=303)
    owner = str(site.get("username") or "")
    if admin:
        # Admin may manage any site; sync selected user for nav consistency
        if owner:
            request.session["admin_selected_user"] = owner
    else:
        user = current_user(request)
        if not user or user.get("username") != owner:
            return RedirectResponse("/u/sites", status_code=303)
    try:
        scope_rel = files_svc.site_scope_rel(site)
    except Exception:
        return RedirectResponse(
            ("/sites" if admin else "/u/sites"),
            status_code=303,
        )
    base = f"/sites/{site_id}/files" if admin else f"/u/sites/{site_id}/files"
    back = "/sites" if admin else "/u/sites"
    return site, owner, scope_rel, base, back


def _site_files_listing_response(request, access, path: str, *, error=None, ok=None):
    site, owner, scope_rel, files_base, sites_back = access
    listing = {"rel": "", "entries": [], "parent": None, "scope_rel": scope_rel}
    err = error
    try:
        listing = files_svc.list_dir(owner, path, scope_rel=scope_rel)
    except Exception as exc:  # noqa: BLE001
        err = str(exc)
    return templates.TemplateResponse(request, 
        "files.html",
        ctx(
            request,
            owner=owner,
            site=site,
            listing=listing,
            files_base=files_base,
            sites_back=sites_back,
            error=err,
            ok=ok,
        ),
    )


@app.get("/sites/{site_id}/files", response_class=HTMLResponse)
async def admin_site_files(request: Request, site_id: str, path: str = ""):
    access = _site_files_access(request, site_id, admin=True)
    if isinstance(access, RedirectResponse):
        return access
    return _site_files_listing_response(request, access, path)


@app.get("/sites/{site_id}/files/edit", response_class=HTMLResponse)
async def admin_site_files_edit(request: Request, site_id: str, path: str = ""):
    access = _site_files_access(request, site_id, admin=True)
    if isinstance(access, RedirectResponse):
        return access
    site, owner, scope_rel, files_base, sites_back = access
    error = None
    editor = {"rel": path, "content": ""}
    parent = ""
    try:
        editor = files_svc.read_text_file(owner, path, scope_rel=scope_rel)
        parent = str(Path(editor["rel"]).parent)
        if parent == ".":
            parent = ""
    except Exception as exc:  # noqa: BLE001
        error = str(exc)
    return templates.TemplateResponse(request, 
        "files_edit.html",
        ctx(
            request,
            owner=owner,
            site=site,
            editor=editor,
            parent=parent,
            files_base=files_base,
            sites_back=sites_back,
            error=error,
            ok=None,
        ),
    )


@app.post("/sites/{site_id}/files/save")
async def admin_site_files_save(
    request: Request, site_id: str, path: str = Form(...), content: str = Form("")
):
    access = _site_files_access(request, site_id, admin=True)
    if isinstance(access, RedirectResponse):
        return access
    site, owner, scope_rel, files_base, sites_back = access
    error = ok = None
    editor = {"rel": path, "content": content}
    try:
        files_svc.write_text_file(owner, path, content, scope_rel=scope_rel)
        editor = files_svc.read_text_file(owner, path, scope_rel=scope_rel)
        ok = "Saved."
    except Exception as exc:  # noqa: BLE001
        error = str(exc)
    parent = str(Path(path).parent)
    if parent == ".":
        parent = ""
    return templates.TemplateResponse(request, 
        "files_edit.html",
        ctx(
            request,
            owner=owner,
            site=site,
            editor=editor,
            parent=parent,
            files_base=files_base,
            sites_back=sites_back,
            error=error,
            ok=ok,
        ),
    )


@app.post("/sites/{site_id}/files/mkdir")
async def admin_site_files_mkdir(
    request: Request, site_id: str, path: str = Form(""), name: str = Form(...)
):
    access = _site_files_access(request, site_id, admin=True)
    if isinstance(access, RedirectResponse):
        return access
    _site, owner, scope_rel, files_base, _back = access
    try:
        files_svc.mkdir(owner, path, name, scope_rel=scope_rel)
    except Exception as exc:  # noqa: BLE001
        return _site_files_listing_response(request, access, path, error=str(exc))
    return RedirectResponse(f"{files_base}?path={path}", status_code=303)


@app.post("/sites/{site_id}/files/upload")
async def admin_site_files_upload(request: Request, site_id: str):
    access = _site_files_access(request, site_id, admin=True)
    if isinstance(access, RedirectResponse):
        return access
    _site, owner, scope_rel, files_base, _back = access
    form = await request.form()
    path = str(form.get("path") or "")
    upload = form.get("file")
    try:
        if upload is None or not hasattr(upload, "read"):
            raise ValueError("No file uploaded")
        data = await upload.read()
        files_svc.upload_file(
            owner, path, getattr(upload, "filename", "upload.bin"), data, scope_rel=scope_rel
        )
    except Exception as exc:  # noqa: BLE001
        return _site_files_listing_response(request, access, path, error=str(exc))
    return RedirectResponse(f"{files_base}?path={path}", status_code=303)


@app.post("/sites/{site_id}/files/delete")
async def admin_site_files_delete(request: Request, site_id: str, path: str = Form(...)):
    access = _site_files_access(request, site_id, admin=True)
    if isinstance(access, RedirectResponse):
        return access
    _site, owner, scope_rel, files_base, _back = access
    parent = str(Path(path).parent)
    if parent == ".":
        parent = ""
    try:
        files_svc.delete_path(owner, path, scope_rel=scope_rel)
    except Exception:
        pass
    return RedirectResponse(f"{files_base}?path={parent}", status_code=303)


@app.get("/u/sites/{site_id}/files", response_class=HTMLResponse)
async def user_site_files(request: Request, site_id: str, path: str = ""):
    access = _site_files_access(request, site_id, admin=False)
    if isinstance(access, RedirectResponse):
        return access
    return _site_files_listing_response(request, access, path)


@app.get("/u/sites/{site_id}/files/edit", response_class=HTMLResponse)
async def user_site_files_edit(request: Request, site_id: str, path: str = ""):
    access = _site_files_access(request, site_id, admin=False)
    if isinstance(access, RedirectResponse):
        return access
    site, owner, scope_rel, files_base, sites_back = access
    error = None
    editor = {"rel": path, "content": ""}
    parent = ""
    try:
        editor = files_svc.read_text_file(owner, path, scope_rel=scope_rel)
        parent = str(Path(editor["rel"]).parent)
        if parent == ".":
            parent = ""
    except Exception as exc:  # noqa: BLE001
        error = str(exc)
    return templates.TemplateResponse(request, 
        "files_edit.html",
        ctx(
            request,
            owner=owner,
            site=site,
            editor=editor,
            parent=parent,
            files_base=files_base,
            sites_back=sites_back,
            error=error,
            ok=None,
        ),
    )


@app.post("/u/sites/{site_id}/files/save")
async def user_site_files_save(
    request: Request, site_id: str, path: str = Form(...), content: str = Form("")
):
    access = _site_files_access(request, site_id, admin=False)
    if isinstance(access, RedirectResponse):
        return access
    site, owner, scope_rel, files_base, sites_back = access
    error = ok = None
    editor = {"rel": path, "content": content}
    try:
        files_svc.write_text_file(owner, path, content, scope_rel=scope_rel)
        editor = files_svc.read_text_file(owner, path, scope_rel=scope_rel)
        ok = "Saved."
    except Exception as exc:  # noqa: BLE001
        error = str(exc)
    parent = str(Path(path).parent)
    if parent == ".":
        parent = ""
    return templates.TemplateResponse(request, 
        "files_edit.html",
        ctx(
            request,
            owner=owner,
            site=site,
            editor=editor,
            parent=parent,
            files_base=files_base,
            sites_back=sites_back,
            error=error,
            ok=ok,
        ),
    )


@app.post("/u/sites/{site_id}/files/mkdir")
async def user_site_files_mkdir(
    request: Request, site_id: str, path: str = Form(""), name: str = Form(...)
):
    access = _site_files_access(request, site_id, admin=False)
    if isinstance(access, RedirectResponse):
        return access
    _site, owner, scope_rel, files_base, _back = access
    try:
        files_svc.mkdir(owner, path, name, scope_rel=scope_rel)
    except Exception as exc:  # noqa: BLE001
        return _site_files_listing_response(request, access, path, error=str(exc))
    return RedirectResponse(f"{files_base}?path={path}", status_code=303)


@app.post("/u/sites/{site_id}/files/upload")
async def user_site_files_upload(request: Request, site_id: str):
    access = _site_files_access(request, site_id, admin=False)
    if isinstance(access, RedirectResponse):
        return access
    _site, owner, scope_rel, files_base, _back = access
    form = await request.form()
    path = str(form.get("path") or "")
    upload = form.get("file")
    try:
        if upload is None or not hasattr(upload, "read"):
            raise ValueError("No file uploaded")
        data = await upload.read()
        files_svc.upload_file(
            owner, path, getattr(upload, "filename", "upload.bin"), data, scope_rel=scope_rel
        )
    except Exception as exc:  # noqa: BLE001
        return _site_files_listing_response(request, access, path, error=str(exc))
    return RedirectResponse(f"{files_base}?path={path}", status_code=303)


@app.post("/u/sites/{site_id}/files/delete")
async def user_site_files_delete(request: Request, site_id: str, path: str = Form(...)):
    access = _site_files_access(request, site_id, admin=False)
    if isinstance(access, RedirectResponse):
        return access
    _site, owner, scope_rel, files_base, _back = access
    parent = str(Path(path).parent)
    if parent == ".":
        parent = ""
    try:
        files_svc.delete_path(owner, path, scope_rel=scope_rel)
    except Exception:
        pass
    return RedirectResponse(f"{files_base}?path={parent}", status_code=303)



@app.post("/databases/{db_id}/adminer", response_class=HTMLResponse)
async def databases_adminer(request: Request, db_id: str):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    owner = selected_admin_user(request)
    if not owner:
        return RedirectResponse("/databases", status_code=303)
    try:
        adminer_svc.ensure_container()
        creds = adminer_svc.get_database_credentials(db_id, owner)
        host = adminer_svc.pick_public_host(owner)
        launch = adminer_svc.adminer_open_context(creds, host)
    except Exception as exc:  # noqa: BLE001
        return templates.TemplateResponse(request, 
            "databases.html",
            ctx(
                request,
                error=str(exc),
                ok=None,
                created=None,
                hosting_users=users.list_hosting_users(),
                database_list=databases.list_databases(owner),
            ),
        )
    return templates.TemplateResponse(request, "adminer_launch.html", ctx(request, launch=launch))


@app.get("/u/databases", response_class=HTMLResponse)
async def user_databases_page(request: Request):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    owner = current_user(request)["username"]
    return templates.TemplateResponse(request, 
        "user/databases.html",
        ctx(request, database_list=databases.list_databases(owner), error=None),
    )


def _backup_public_key(username: str) -> str:
    try:
        return site_backups.ssh_public_key(username)
    except Exception:  # noqa: BLE001 - the page must still load without ssh-keygen
        return "unavailable (ssh-keygen failed on this server)"


def _ssh_page(request: Request, username: str, prefix: str) -> HTMLResponse:
    try:
        keys, error = users.list_ssh_keys(username), request.session.pop("ssh_error", None)
    except Exception as exc:  # noqa: BLE001
        keys, error = [], str(exc)
    return templates.TemplateResponse(request, "user/ssh.html", ctx(
        request, ssh_user=username, ssh_keys=keys, prefix=prefix, error=error,
        ssh_host=load_features().get("hostname") or request.url.hostname,
        ok=request.session.pop("ssh_ok", None),
    ))


def _ssh_change(request: Request, username: str, prefix: str, key: str, remove: str) -> RedirectResponse:
    try:
        if remove:
            users.remove_ssh_key(username, remove)
            request.session["ssh_ok"] = "Key removed"
        else:
            users.add_ssh_key(username, key)
            request.session["ssh_ok"] = "Key added. You can log in now."
    except Exception as exc:  # noqa: BLE001
        request.session["ssh_error"] = str(exc)
    return RedirectResponse(prefix, status_code=303)


@app.get("/ssh", response_class=HTMLResponse)
async def admin_ssh_page(request: Request):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = selected_admin_user(request)
    if not username:
        return RedirectResponse("/users", status_code=303)
    return _ssh_page(request, username, "/ssh")


@app.post("/ssh")
async def admin_ssh_change(request: Request, key: str = Form(""), remove: str = Form("")):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = selected_admin_user(request)
    if not username:
        return RedirectResponse("/users", status_code=303)
    return _ssh_change(request, username, "/ssh", key, remove)


@app.get("/u/ssh", response_class=HTMLResponse)
async def user_ssh_page(request: Request):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    return _ssh_page(request, gate["username"], "/u/ssh")


@app.post("/u/ssh")
async def user_ssh_change(request: Request, key: str = Form(""), remove: str = Form("")):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    return _ssh_change(request, gate["username"], "/u/ssh", key, remove)


def _render_backups_page(request: Request, username: str, prefix: str, section: str = "main") -> HTMLResponse:
    flash_ok = request.session.pop("u_backups_ok", None)
    flash_error = request.session.pop("u_backups_error", None)
    return templates.TemplateResponse(request, 
        "user/backups.html",
        ctx(
            request,
            site_list=sites.list_sites_for_user(username),
            domain_list=sorted({
                str(s.get("domain") or "") for s in sites.list_sites_for_user(username) if s.get("domain")
            }),
            backup_list=site_backups.list_backups(username),
            job_list=site_backups.list_backup_jobs(username),
            schedule=site_backups.get_schedule(username),
            ssh_public_key=_backup_public_key(username),
            keep_per_site=site_backups.DEFAULT_KEEP_PER_SITE,
            url_prefix=prefix,
            section=section,
            ok=flash_ok,
            error=flash_error,
        ),
    )


@app.get("/backups", response_class=HTMLResponse)
async def admin_backups_page(request: Request):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = selected_admin_user(request)
    if not username:
        request.session["users_error"] = "Pick a hosting user in the Working-in menu first — backups belong to accounts."
        return RedirectResponse("/users", status_code=303)
    return _render_backups_page(request, username, "/backups")


@app.get("/u/backups", response_class=HTMLResponse)
async def user_backups_page(request: Request):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    return _render_backups_page(request, gate["username"], "/u/backups")


@app.post("/backups/create")
async def admin_backups_create(
    request: Request,
    site_id: str = Form(""),
    scope: str = Form("site"),
    destination: str = Form("local"),
    ssh_host: str = Form(""),
    ssh_port: str = Form("22"),
    ssh_username: str = Form(""),
    ssh_password: str = Form(""),
    ssh_path: str = Form(""),
    ftp_host: str = Form(""),
    ftp_port: str = Form("21"),
    ftp_username: str = Form(""),
    ftp_password: str = Form(""),
    ftp_path: str = Form(""),
    ftp_tls: str = Form(""),
):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = selected_admin_user(request)
    if not username:
        return RedirectResponse("/users", status_code=303)
    try:
        if scope == "account":
            result = site_backups.create_account_backup(username)
            what = f"full account ({result.get('site_count')} site(s))"
        else:
            result = site_backups.create_backup(username, site_id.strip())
            what = str(result.get("domain") or "site")
    except Exception as exc:  # noqa: BLE001
        request.session["u_backups_error"] = str(exc)
        return RedirectResponse("/backups", status_code=303)

    archive_name = str(result.get("name") or "")
    base_msg = f"Backup created for {what}: {archive_name}"

    if destination == "download":
        return RedirectResponse(f"/backups/download/{archive_name}", status_code=303)

    if destination in {"ssh", "ftp"}:
        try:
            from pathlib import Path as _Path

            archive = _Path(str(result.get("path") or ""))
            if destination == "ssh":
                pushed = site_backups.push_archive_ssh(
                    archive,
                    host=ssh_host,
                    port=int(ssh_port or 22),
                    username=ssh_username,
                    password=ssh_password,
                    remote_path=ssh_path,
                    key_owner=username,
                )
            else:
                pushed = site_backups.push_archive_ftp(
                    archive,
                    host=ftp_host,
                    port=int(ftp_port or 21),
                    username=ftp_username,
                    password=ftp_password,
                    remote_path=ftp_path,
                    use_tls=ftp_tls == "on",
                )
            request.session["u_backups_ok"] = f"{base_msg} — sent to {pushed.get('dest')}"
        except Exception as exc:  # noqa: BLE001
            request.session["u_backups_error"] = (
                f"{base_msg} — the archive is stored on this server, "
                f"but sending it failed: {exc}"
            )
        return RedirectResponse("/backups", status_code=303)

    v = result.get("verify") if isinstance(result.get("verify"), dict) else {}
    vflag = " — verified intact" if v.get("ok") else (" — WARNING: verification failed: " + str(v.get("error")) if v.get("error") else "")
    request.session["u_backups_ok"] = base_msg + (
        " (includes database)" if result.get("has_database") else ""
    ) + vflag
    return RedirectResponse("/backups", status_code=303)




@app.post("/backups/verify/{name}")
async def admin_backups_verify(request: Request, name: str):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = selected_admin_user(request)
    if not username:
        return RedirectResponse("/users", status_code=303)
    try:
        result = site_backups.verify_backup(username, name)
        if result.get("ok"):
            request.session["u_backups_ok"] = f"{name} verified — archive is intact ({result.get('file_count', 0)} files)"
        else:
            request.session["u_backups_error"] = f"{name} FAILED verification: {result.get('error') or 'unknown problem'} — do not rely on this backup"
    except FileNotFoundError:
        request.session["u_backups_error"] = "Backup not found"
    except Exception as exc:  # noqa: BLE001
        request.session["u_backups_error"] = f"Verification failed: {exc}"
    return RedirectResponse("/backups", status_code=303)


@app.get("/backups/download/{name}")
async def admin_backups_download(request: Request, name: str):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = selected_admin_user(request)
    if not username:
        return RedirectResponse("/users", status_code=303)
    try:
        path = site_backups.get_backup_file(username, name)
    except (FileNotFoundError, ValueError):
        return RedirectResponse("/backups", status_code=303)
    return FileResponse(str(path), filename=name, media_type="application/gzip")


@app.post("/backups/delete")
async def admin_backups_delete(request: Request, name: str = Form("")):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = selected_admin_user(request)
    if not username:
        return RedirectResponse("/users", status_code=303)
    try:
        site_backups.delete_backup(username, name)
        request.session["u_backups_ok"] = f"Backup {name} deleted"
    except Exception as exc:  # noqa: BLE001
        request.session["u_backups_error"] = f"Could not delete backup: {exc}"
    return RedirectResponse("/backups", status_code=303)


@app.post("/backups/restore")
async def admin_backups_restore(request: Request, name: str = Form("")):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = selected_admin_user(request)
    if not username:
        return RedirectResponse("/users", status_code=303)
    try:
        result = site_backups.restore_backup(username, name.strip())
        request.session["u_backups_ok"] = (
            f"Restored {result.get('domain')}"
            + (" including database" if result.get("database_restored") else "")
        )
    except Exception as exc:  # noqa: BLE001
        request.session["u_backups_error"] = f"Restore failed: {exc}"
    return RedirectResponse("/backups", status_code=303)


@app.post("/u/backups/schedule")
async def user_backups_schedule(request: Request, use_key: str = Form(""), daily: str = Form(""), weekly: str = Form(""), monthly: str = Form(""), destination: str = Form("local"), host: str = Form(""), port: str = Form(""), remote_username: str = Form(""), remote_password: str = Form(""), remote_path: str = Form("")):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    site_backups.save_schedule(gate["username"], {"daily": daily, "weekly": weekly, "monthly": monthly, "destination": destination, "host": host, "port": port, "username": remote_username, "password": remote_password, "path": remote_path, "use_key": use_key})
    on = [k for k, v in {"daily": daily, "weekly": weekly, "monthly": monthly}.items() if v]
    request.session["u_backups_ok"] = "Backup schedule saved: " + (", ".join(on) if on else "automatic backups off")
    return RedirectResponse("/u/backups", status_code=303)


@app.post("/backups/schedule")
async def admin_backups_schedule(request: Request, use_key: str = Form(""), daily: str = Form(""), weekly: str = Form(""), monthly: str = Form(""), destination: str = Form("local"), host: str = Form(""), port: str = Form(""), remote_username: str = Form(""), remote_password: str = Form(""), remote_path: str = Form("")):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = selected_admin_user(request)
    if not username:
        return RedirectResponse("/users", status_code=303)
    site_backups.save_schedule(username, {"daily": daily, "weekly": weekly, "monthly": monthly, "destination": destination, "host": host, "port": port, "username": remote_username, "password": remote_password, "path": remote_path, "use_key": use_key})
    on = [k for k, v in {"daily": daily, "weekly": weekly, "monthly": monthly}.items() if v]
    request.session["u_backups_ok"] = "Backup schedule saved: " + (", ".join(on) if on else "automatic backups off")
    return RedirectResponse("/backups", status_code=303)



def _section_routes():
    pass


@app.get("/backups/schedule", response_class=HTMLResponse)
async def admin_backups_schedule_page(request: Request):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    u = selected_admin_user(request)
    if not u:
        return RedirectResponse("/users", status_code=303)
    return _render_backups_page(request, u, "/backups", "schedule")


@app.get("/backups/report", response_class=HTMLResponse)
async def admin_backups_report_page(request: Request):
    gate = require_admin(request)
    if isinstance(gate, RedirectResponse):
        return gate
    u = selected_admin_user(request)
    if not u:
        return RedirectResponse("/users", status_code=303)
    return _render_backups_page(request, u, "/backups", "report")


@app.get("/u/backups/schedule", response_class=HTMLResponse)
async def user_backups_schedule_page(request: Request):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    return _render_backups_page(request, gate["username"], "/u/backups", "schedule")


@app.get("/u/backups/report", response_class=HTMLResponse)
async def user_backups_report_page(request: Request):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    return _render_backups_page(request, gate["username"], "/u/backups", "report")


@app.post("/u/backups/create")
async def user_backups_create(
    request: Request,
    site_id: str = Form(""),
    scope: str = Form("site"),
    destination: str = Form("local"),
    ssh_host: str = Form(""),
    ssh_port: str = Form("22"),
    ssh_username: str = Form(""),
    ssh_password: str = Form(""),
    ssh_path: str = Form(""),
    ftp_host: str = Form(""),
    ftp_port: str = Form("21"),
    ftp_username: str = Form(""),
    ftp_password: str = Form(""),
    ftp_path: str = Form(""),
    ftp_tls: str = Form("on"),
):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    try:
        if scope == "account":
            result = site_backups.create_account_backup(username)
            what = f"full account ({result.get('site_count')} site(s))"
        else:
            result = site_backups.create_backup(username, site_id.strip())
            what = str(result.get("domain") or "site")
    except Exception as exc:  # noqa: BLE001
        request.session["u_backups_error"] = str(exc)
        return RedirectResponse("/u/backups", status_code=303)

    archive_name = str(result.get("name") or "")
    base_msg = f"Backup created for {what}: {archive_name}"

    if destination == "download":
        return RedirectResponse(f"/u/backups/download/{archive_name}", status_code=303)

    if destination in {"ssh", "ftp"}:
        try:
            from pathlib import Path as _Path

            archive = _Path(str(result.get("path") or ""))
            if destination == "ssh":
                pushed = site_backups.push_archive_ssh(
                    archive,
                    host=ssh_host,
                    port=int(ssh_port or 22),
                    username=ssh_username,
                    password=ssh_password,
                    remote_path=ssh_path,
                    key_owner=username,
                )
            else:
                pushed = site_backups.push_archive_ftp(
                    archive,
                    host=ftp_host,
                    port=int(ftp_port or 21),
                    username=ftp_username,
                    password=ftp_password,
                    remote_path=ftp_path,
                    use_tls=ftp_tls == "on",
                )
            request.session["u_backups_ok"] = f"{base_msg} — sent to {pushed.get('dest')}"
        except Exception as exc:  # noqa: BLE001
            request.session["u_backups_error"] = (
                f"{base_msg} — the archive is stored on this server, "
                f"but sending it failed: {exc}"
            )
        return RedirectResponse("/u/backups", status_code=303)

    v = result.get("verify") if isinstance(result.get("verify"), dict) else {}
    vflag = " — verified intact" if v.get("ok") else (" — WARNING: verification failed: " + str(v.get("error")) if v.get("error") else "")
    request.session["u_backups_ok"] = base_msg + (
        " (includes database)" if result.get("has_database") else ""
    ) + vflag
    return RedirectResponse("/u/backups", status_code=303)


def _backup_sweeper_loop() -> None:
    import time as _t
    _t.sleep(120)  # let the panel settle after boot
    while True:
        try:
            site_backups.sweep_expired_backups()
            site_backups.run_due_schedules()
        except Exception:  # noqa: BLE001
            pass
        _t.sleep(3600)


import threading as _threading

_threading.Thread(target=_backup_sweeper_loop, daemon=True).start()


@app.post("/u/backups/verify/{name}")
async def user_backups_verify(request: Request, name: str):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = str(request.session.get("hosting_user") or "")
    try:
        result = site_backups.verify_backup(username, name)
        if result.get("ok"):
            request.session["u_backups_ok"] = (
                f"{name} verified — archive is intact ({result.get('file_count', 0)} files)"
            )
        else:
            request.session["u_backups_error"] = (
                f"{name} FAILED verification: {result.get('error') or 'unknown problem'} — do not rely on this backup"
            )
    except FileNotFoundError:
        request.session["u_backups_error"] = "Backup not found"
    except Exception as exc:  # noqa: BLE001
        request.session["u_backups_error"] = f"Verification failed: {exc}"
    return RedirectResponse("/u/backups", status_code=303)


@app.get("/u/backups/download/{name}")
async def user_backups_download(request: Request, name: str):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    try:
        path = site_backups.get_backup_file(username, name)
    except (ValueError, FileNotFoundError) as exc:
        request.session["u_backups_error"] = str(exc)
        return RedirectResponse("/u/backups", status_code=303)
    return FileResponse(
        path,
        filename=path.name,
        media_type="application/gzip",
    )


@app.post("/u/backups/restore")
async def user_backups_restore(request: Request, name: str = Form(...)):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    try:
        result = site_backups.restore_backup(username, name.strip())
        request.session["u_backups_ok"] = (
            f"Restored {result.get('domain')}"
            + (" including database" if result.get("database_restored") else "")
            + ". The site container was restarted."
        )
    except Exception as exc:  # noqa: BLE001
        request.session["u_backups_error"] = str(exc)
    return RedirectResponse("/u/backups", status_code=303)


@app.post("/u/backups/delete")
async def user_backups_delete(request: Request, name: str = Form(...)):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    username = gate["username"]
    try:
        site_backups.delete_backup(username, name.strip())
        request.session["u_backups_ok"] = f"Deleted {name.strip()}"
    except Exception as exc:  # noqa: BLE001
        request.session["u_backups_error"] = str(exc)
    return RedirectResponse("/u/backups", status_code=303)


@app.post("/u/databases/{db_id}/adminer", response_class=HTMLResponse)
async def user_databases_adminer(request: Request, db_id: str):
    gate = require_hosting_user(request)
    if isinstance(gate, RedirectResponse):
        return gate
    owner = current_user(request)["username"]
    try:
        adminer_svc.ensure_container()
        creds = adminer_svc.get_database_credentials(db_id, owner)
        host = adminer_svc.pick_public_host(owner)
        launch = adminer_svc.adminer_open_context(creds, host)
    except Exception as exc:  # noqa: BLE001
        return templates.TemplateResponse(request, 
            "user/databases.html",
            ctx(request, database_list=databases.list_databases(owner), error=str(exc)),
        )
    return templates.TemplateResponse(request, "adminer_launch.html", ctx(request, launch=launch))



@app.get("/health")
async def health():
    return {"status": "ok", "features": load_features()}


@app.post("/webhook/git/{site_id}")
async def git_webhook_legacy(request: Request, site_id: str):
    """Old unauthenticated webhook path — retired.

    Site ids are predictable (username__domain) and the payload controlled the
    repository URL, so this endpoint was an unauthenticated code-execution
    vector. Deploy webhooks must use the per-site secret URL shown in the
    site settings page.
    """
    return JSONResponse(
        {
            "ok": False,
            "error": "This webhook URL is retired. Copy the secret deploy URL "
            "from the site's settings page in the panel.",
        },
        status_code=403,
    )


@app.post("/webhook/git/{site_id}/{secret}")
async def git_webhook(request: Request, site_id: str, secret: str):
    """Authenticated GitHub/GitLab webhook for auto-deploy on push.

    The shared secret in the URL authenticates the caller; the repository
    and branch come from the owner-controlled site configuration, never
    from the webhook payload (which is only a trigger).
    """
    try:
        site = sites.get_site(site_id)
        if not site:
            return JSONResponse({"ok": False, "error": "Site not found"}, status_code=404)

        expected = str(site.get("deploy_secret") or "")
        if not expected or not secrets.compare_digest(expected, secret):
            return JSONResponse({"ok": False, "error": "Invalid deploy secret"}, status_code=403)

        repo_url = str(site.get("git_repo") or "").strip()
        branch = str(site.get("git_branch") or "main").strip() or "main"
        if not repo_url:
            return JSONResponse(
                {"ok": False, "error": "No git repository configured for this site"},
                status_code=400,
            )

        username = site.get("username")
        result = git_deploy.deploy_from_git_webhook(site_id, username, repo_url, branch)
        status = 200 if result.get("ok") else 500
        return JSONResponse(result, status_code=status)
    except Exception as exc:  # noqa: BLE001
        return JSONResponse({"ok": False, "error": str(exc)[-200:]}, status_code=500)


def _deploy(
    username: str,
    domain: str,
    stack_id: str,
    create_db: str,
    version: str | None = None,
    progress: Any = None,
    app_opts: dict[str, str] | None = None,
    app_version: str | None = None,
) -> dict[str, Any]:
    def p(msg: str, pct: int | None = None) -> None:
        if progress:
            progress(msg, pct)

    if not users.get_hosting_user(username):
        raise ValueError(f"Hosting user not found: {username}")
    domain = domains.validate_site_hostname(username, domain)
    stack = stacks.get_stack(stack_id)
    if not stack:
        raise ValueError("Unknown stack")
    db_info = None
    needs_db = bool(stack.get("requires"))
    if create_db != "none" and (needs_db or create_db in ("mariadb", "postgres")):
        p("Provisioning database…", 8)
        engine = create_db if create_db in ("mariadb", "postgres") else None
        engine = databases.pick_engine_for_stack(stack, engine)
        if not engine and needs_db:
            raise ValueError("This stack needs a database engine that is not installed")
        if engine:
            db_info = databases.create_database(engine, prefix=username[:8])
            p(f"Database ready ({engine})", 15)
    elif needs_db and create_db == "none":
        raise ValueError("This stack requires a database")
    ver = (version or "").strip() or None
    app_ver = (app_version or "").strip() or None
    return sites.deploy_site(
        username,
        domain.strip().lower(),
        stack_id,
        db_info,
        version=ver,
        progress=progress,
        app_opts=app_opts,
        app_version=app_ver,
    )
