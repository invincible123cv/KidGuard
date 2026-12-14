"""Server-rendered dashboard (Jinja2 + HTMX). Every write: session + CSRF + role check + owner filter."""
from __future__ import annotations

import re
from typing import Annotated

from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from pydantic import ValidationError
from sqlalchemy import func, select

from .. import crypto, security
from ..deps import (Account, CsrfDep, DbDep, ParentOnly, SettingsDep, client_ip, get_optional_pair, get_session_pair,
                    rate_limit)
from ..errors import ApiError
from ..models import Audit, Child, Command, Device, Parent, Request as ChildRequest, WebSession
from ..policy_eval import (DAYS, apply_preset, domain_rules_to_text, parse_policy_form, schedule_ranges)
from ..schemas_core import CATEGORIES
from ..services import access, overview
from ..services import aggregation as ag
from ..services import totp
from ..services.audit import audit_to_dict, write_audit
from ..services.children import (create_child, create_child_login, decide_request, dispatch_commands, push_commands,
                                 revoke_device_and_notify, save_policy_and_notify)
from ..services.commands import latency_rows
from ..services.connect_code import make_connect_code
from ..services.devices import create_pairing_code
from ..services.pin import cert_fingerprint
from ..services.policy_service import (editable_part, latest_policy_row, load_default_profile, policy_content)
from ..services.report_data import build_report, request_list, rollup_rows
from ..services.retention import delete_all_child_data, purge_old_data
from ..timeutil import utcnow
from .auth import authenticate, create_session, set_session_cookie

router = APIRouter(include_in_schema=False)

FLASH = {
    "saved": "Đã lưu. Thay đổi đang được gửi tới máy tính.",
    "child_added": "Đã thêm con.",
    "child_login": "Đã tạo tài khoản chỉ-xem cho con.",
    "sent": "Đã gửi tới máy tính.",
    "decided": "Đã gửi câu trả lời cho con.",
    "deleted": "Đã xóa toàn bộ dữ liệu ghi nhận và báo máy tính xóa bộ nhớ đệm của nó.",
    "removed": "Đã gỡ máy tính.",
    "totp_on": "Đã bật đăng nhập hai bước.",
    "totp_off": "Đã tắt đăng nhập hai bước.",
    "purged": "Đã xóa dữ liệu cũ.",
}

LOGIN_ERROR_VI = "Thông tin đăng nhập không đúng, hoặc đã thử sai quá nhiều lần (tài khoản bị khóa 15 phút)."
CSRF_ORIGIN_VI = "Yêu cầu từ trang khác bị từ chối."
_PW_ERRORS_VI = {
    "Password is too long.": "Mật khẩu quá dài.",
    "Password cannot be only spaces.": "Mật khẩu không được chỉ gồm khoảng trắng.",
    "Password must not be the same as your login.": "Mật khẩu không được trùng với tên đăng nhập.",
    "Password is too repetitive.": "Mật khẩu quá lặp lại, hãy dùng nhiều ký tự khác nhau hơn.",
}
_FIELD_VI = {"weekday minutes": "Số phút ngày đi học", "weekend minutes": "Số phút cuối tuần",
             "offline expiry days": "Số ngày chờ khi mất kết nối"}


def vi_password_error(msg: str | None) -> str | None:
    """Vietnamese text for security.validate_password() results (the English text stays for the JSON API)."""
    if not msg:
        return msg
    if msg.startswith("Password must be at least"):
        return f"Mật khẩu phải có ít nhất {security.MIN_PASSWORD_LENGTH} ký tự."
    return _PW_ERRORS_VI.get(msg, msg)


def vi_form_error(msg: str) -> str:
    """Vietnamese text for the ValueErrors raised by policy_eval's form parsing. Unknown messages pass through."""
    m = re.fullmatch(r"(.+) must be a whole number", msg)
    if m:
        return f"{_FIELD_VI.get(m.group(1), m.group(1))} phải là số nguyên."
    m = re.fullmatch(r"(.+) must be between (\d+) and (\d+)", msg)
    if m:
        return f"{_FIELD_VI.get(m.group(1), m.group(1))} phải nằm trong khoảng {m.group(2)} đến {m.group(3)}."
    if msg.startswith("budgets must look like"):
        return "Ngân sách phải có dạng  games=45  (mỗi dòng một mục, đơn vị là phút)."
    if msg == "unknown preset":
        return "Mẫu khung giờ không hợp lệ."
    return msg


# ------------------------------------------------------------------ helpers --
def render(request: Request, name: str, ctx: dict | None = None, status: int = 200) -> HTMLResponse:
    pair = getattr(request.state, "web_session", None)
    base = {"flash": FLASH.get(request.query_params.get("m", "")), "csrf_token": pair.csrf_token if pair else "",
            "account": getattr(request.state, "account", None)}
    base.update(ctx or {})
    return request.app.state.templates.TemplateResponse(request, name, base, status_code=status)


def with_account(request: Request, account: Parent) -> Parent:
    request.state.account = account
    return account


async def form_fields(request: Request) -> dict[str, list[str]]:
    form = await request.form()
    out: dict[str, list[str]] = {}
    for k, v in form.multi_items():
        if isinstance(v, str):
            out.setdefault(k, []).append(v)
    return out


def first(fields: dict[str, list[str]], key: str, default: str = "") -> str:
    v = fields.get(key)
    return v[0] if v else default


def go(url: str, msg: str | None = None) -> RedirectResponse:
    sep = "&" if "?" in url else "?"
    return RedirectResponse(url + (f"{sep}m={msg}" if msg else ""), status_code=303)


def is_htmx(request: Request) -> bool:
    return request.headers.get("hx-request") == "true"


def first_error(exc: ValidationError) -> str:
    e = exc.errors()[0]
    loc = ".".join(str(p) for p in e["loc"] if not isinstance(p, int))
    return f"{loc}: {e['msg']}" if loc else e["msg"]


def pending_count(db, child: Child) -> int:
    """Open requests for the sidebar badge (read-only)."""
    return db.scalar(select(func.count()).select_from(ChildRequest).where(
        ChildRequest.child_id == child.id, ChildRequest.status == "pending")) or 0


def home_for(account: Parent) -> str:
    return {"child_view": "/child", "admin": "/admin"}.get(account.role, "/dashboard")


# ---------------------------------------------------------- login / register --
@router.get("/", response_class=HTMLResponse)
def index(pair: Annotated[tuple | None, Depends(get_optional_pair)]):
    return go(home_for(pair[1])) if pair else go("/login")


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request, settings: SettingsDep):
    return render(request, "login.html", {"error": None, "allow_registration": settings.allow_registration})


@router.post("/login", response_class=HTMLResponse, dependencies=[Depends(rate_limit("login"))])
async def login_submit(request: Request, db: DbDep, settings: SettingsDep):
    fields = await form_fields(request)
    if not security.origin_ok(request.headers.get("origin"), request.headers.get("host")):
        raise ApiError(403, "csrf_failed", CSRF_ORIGIN_VI)
    ip = client_ip(request, settings)
    try:
        acct = authenticate(db, settings, first(fields, "login"), first(fields, "password"), first(fields, "totp") or None, ip)
    except ApiError as exc:
        detail = LOGIN_ERROR_VI if exc.code == "invalid_credentials" else exc.detail
        return render(request, "login.html", {"error": detail, "allow_registration": settings.allow_registration}, 401)
    token, _ = create_session(db, settings, acct, ip)
    db.commit()
    resp = go(home_for(acct))
    set_session_cookie(resp, settings, token)
    return resp


@router.get("/register", response_class=HTMLResponse)
def register_page(request: Request, settings: SettingsDep):
    if not settings.allow_registration:
        raise ApiError(403, "forbidden", "Tính năng đăng ký đang tắt.")
    return render(request, "register.html", {"error": None})


@router.post("/register", response_class=HTMLResponse, dependencies=[Depends(rate_limit("register"))])
async def register_submit(request: Request, db: DbDep, settings: SettingsDep):
    if not settings.allow_registration:
        raise ApiError(403, "forbidden", "Tính năng đăng ký đang tắt.")
    if not security.origin_ok(request.headers.get("origin"), request.headers.get("host")):
        raise ApiError(403, "csrf_failed", CSRF_ORIGIN_VI)
    f = await form_fields(request)
    email, name, pw = first(f, "email").strip().lower(), first(f, "display_name").strip(), first(f, "password")
    err = None
    if "@" not in email or len(email) > 254 or not name or len(name) > 80:
        err = "Hãy nhập tên của bạn và một địa chỉ email hợp lệ."
    else:
        err = vi_password_error(security.validate_password(pw, email))
    if err is None and db.scalars(select(Parent).where(Parent.login == email)).first():
        err = "Đã có tài khoản dùng email này."
    if err:
        return render(request, "register.html", {"error": err}, 422)
    acct = Parent(login=email, display_name=name, password_hash=security.hash_password(pw), role="parent",
                  created_at=utcnow())
    db.add(acct)
    db.flush()
    ip = client_ip(request, settings)
    write_audit(db, actor=acct, ip=ip, action="auth.register", target_type="parent", target_id=acct.id, summary="Account created")
    token, _ = create_session(db, settings, acct, ip)
    db.commit()
    resp = go("/dashboard")
    set_session_cookie(resp, settings, token)
    return resp


@router.post("/logout", dependencies=[CsrfDep])
def logout(db: DbDep, pair: Annotated[tuple, Depends(get_session_pair)]):
    row = db.get(WebSession, pair[0].id)
    if row:
        db.delete(row)
        db.commit()
    resp = go("/login")
    resp.delete_cookie("og_session", path="/")
    return resp


# ------------------------------------------------------------------ parent home
@router.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request, account: Account, db: DbDep):
    with_account(request, account)
    if account.role != "parent":
        return go(home_for(account))
    cards = []
    for c in access.children_for(db, account):
        devs = access.devices_for_child(db, c)
        pending = db.scalar(select(func.count()).select_from(ChildRequest).where(
            ChildRequest.child_id == c.id, ChildRequest.status == "pending"))
        cards.append({"child": c, "devices": devs, "pending": pending or 0,
                      "used": sum(d.last_used_seconds or 0 for d in devs)})
    return render(request, "dashboard.html", {"cards": cards})


@router.post("/children", dependencies=[CsrfDep])
async def add_child(request: Request, parent: ParentOnly, db: DbDep, settings: SettingsDep):
    f = await form_fields(request)
    name = first(f, "name").strip()
    age_raw = first(f, "age").strip()
    if not name or len(name) > 60 or (age_raw and (not age_raw.isdigit() or not 3 <= int(age_raw) <= 17)):
        raise ApiError(422, "invalid_request", "Hãy nhập tên (tối đa 60 ký tự) và tuổi từ 3 đến 17.")
    child = create_child(db, settings, parent, name, int(age_raw) if age_raw else None, client_ip(request, settings))
    db.commit()
    return go(f"/children/{child.id}", "child_added")


@router.get("/children/{child_id}", response_class=HTMLResponse)
def child_page(child_id: str, request: Request, account: Account, db: DbDep, settings: SettingsDep):
    with_account(request, account)
    child = access.get_child_for(db, account, child_id)
    if account.role == "child_view":
        return go("/child")
    devices = access.devices_for_child(db, child)
    pending = request_list(db, child, "pending")
    log = latency_rows(list(db.scalars(select(Command).where(Command.child_id == child.id)
                                       .order_by(Command.issued_at.desc()).limit(10))))
    row = latest_policy_row(db, child.id)
    report = build_report(db, child, utcnow().date(), 7)
    content = policy_content(row) if row else None
    ov = overview.today_overview(content, rollup_rows(db, child, 1, utcnow().date()), utcnow(),
                                 next((d.last_remaining_seconds for d in devices if d.last_remaining_seconds is not None), None))
    return render(request, "child.html", {"child": child, "devices": devices, "pending": pending, "latency": log,
                                          "policy": content, "report": report, "ov": ov,
                                          "fmt": ag.format_duration, "pending_count": len(pending)})


@router.post("/children/{child_id}/commands", dependencies=[CsrfDep])
async def send_command(child_id: str, request: Request, parent: ParentOnly, db: DbDep, settings: SettingsDep):
    child = access.get_child_for(db, parent, child_id, write=True)
    f = await form_fields(request)
    cmd = first(f, "cmd")
    minutes = int(first(f, "minutes")) if first(f, "minutes").isdigit() else None
    if cmd not in ("lock", "unlock", "add_minutes", "pause", "resume"):
        raise ApiError(422, "invalid_request", "Thao tác không hợp lệ.")
    dispatch_commands(db, settings, request.app.state.hub, request.app.state.session_factory, parent=parent, child=child,
                      cmd=cmd, minutes=minutes, device_id=None, ip=client_ip(request, settings))
    if is_htmx(request):
        return render(request, "partials/flash.html", {"flash": FLASH["sent"]})
    return go(f"/children/{child.id}", "sent")


@router.post("/children/{child_id}/pairing", response_class=HTMLResponse, dependencies=[CsrfDep])
def pairing(child_id: str, request: Request, parent: ParentOnly, db: DbDep, settings: SettingsDep):
    with_account(request, parent)
    child = access.get_child_for(db, parent, child_id, write=True)
    code, row = create_pairing_code(db, settings, parent=parent, child=child, ip=client_ip(request, settings))
    db.commit()
    pin = cert_fingerprint(settings.cert_file)
    server_url = "https://" + request.url.netloc                # the address the parent used to open this page; agents only speak https
    local = urlsplit(server_url).hostname in ("localhost", "127.0.0.1", "::1")
    return render(request, "pairing.html", {"child": child, "code": code, "expires": row.expires_at, "pin": pin,
                                            "server_url": server_url, "is_local": local,
                                            "connect_code": make_connect_code(server_url, code, pin) if pin else "",
                                            "pending_count": pending_count(db, child)})


@router.post("/children/{child_id}/child-login", dependencies=[CsrfDep])
async def child_login(child_id: str, request: Request, parent: ParentOnly, db: DbDep, settings: SettingsDep):
    child = access.get_child_for(db, parent, child_id, write=True)
    f = await form_fields(request)
    create_child_login(db, parent, child, first(f, "login"), first(f, "password"), None, client_ip(request, settings))
    db.commit()
    return go(f"/children/{child.id}", "child_login")


@router.post("/devices/{device_id}/revoke", dependencies=[CsrfDep])
def revoke(device_id: str, request: Request, parent: ParentOnly, db: DbDep, settings: SettingsDep):
    device = access.get_device_for(db, parent, device_id, write=True)
    child_id = device.child_id
    revoke_device_and_notify(db, settings, request.app.state.hub, parent, device, client_ip(request, settings))
    return go(f"/children/{child_id}", "removed")


@router.post("/children/{child_id}/delete-data", dependencies=[CsrfDep])
async def delete_data(child_id: str, request: Request, parent: ParentOnly, db: DbDep, settings: SettingsDep):
    child = access.get_child_for(db, parent, child_id, write=True)
    f = await form_fields(request)
    if first(f, "confirm").strip() != child.name:
        raise ApiError(422, "invalid_request", "Tên bạn nhập không khớp. Chưa xóa gì cả.")
    result = delete_all_child_data(db, child, actor=parent, ip=client_ip(request, settings))
    db.commit()
    push_commands(settings, request.app.state.hub, request.app.state.session_factory, result["commands"])
    return go(f"/children/{child.id}", "deleted")


# ------------------------------------------------------------------- policy ---
def policy_ctx(child: Child, content: dict, error: str | None = None) -> dict:
    blank = {"name": "", "sha256": [], "exe_names": [], "action": "block", "group": None, "reason": ""}
    rules = content["app_rules"] + [blank] * 3
    return {"child": child, "p": content, "error": error, "days": DAYS, "categories": CATEGORIES,
            "app_rows": rules, "app_count": len(rules),
            "block_text": domain_rules_to_text(content["domain_rules"], "block"),
            "allow_text": domain_rules_to_text(content["domain_rules"], "allow"),
            "exempt_text": "\n".join(content["exempt_domains"]),
            "budget_text": "\n".join(f"{b['group']}={b['minutes']}" for b in content["app_budgets"]),
            "ranges": [schedule_ranges(r) for r in content["schedule"]]}


@router.get("/children/{child_id}/policy", response_class=HTMLResponse)
def policy_page(child_id: str, request: Request, account: Account, db: DbDep):
    with_account(request, account)
    child = access.get_child_for(db, account, child_id)
    row = latest_policy_row(db, child.id)
    return render(request, "policy.html", dict(policy_ctx(child, policy_content(row)), pending_count=pending_count(db, child)))


@router.post("/children/{child_id}/policy", response_class=HTMLResponse, dependencies=[CsrfDep])
async def policy_save(child_id: str, request: Request, parent: ParentOnly, db: DbDep, settings: SettingsDep):
    with_account(request, parent)
    child = access.get_child_for(db, parent, child_id, write=True)
    row = latest_policy_row(db, child.id)
    current = policy_content(row)
    fields = await form_fields(request)
    try:
        editable = parse_policy_form(fields, current["timezone"])
        save_policy_and_notify(db, settings, request.app.state.hub, request.app.state.session_factory, parent=parent,
                               child=child, editable=editable, ip=client_ip(request, settings))
    except ValueError as exc:                       # includes pydantic ValidationError (a ValueError subclass)
        msg = ("Giá trị không hợp lệ: " + first_error(exc)) if isinstance(exc, ValidationError) else vi_form_error(str(exc))
        db.rollback()
        return render(request, "policy.html", dict(policy_ctx(child, current, msg), pending_count=pending_count(db, child)), 422)
    return go(f"/children/{child.id}/policy", "saved")


@router.post("/children/{child_id}/policy/preset", dependencies=[CsrfDep])
async def policy_preset(child_id: str, request: Request, parent: ParentOnly, db: DbDep, settings: SettingsDep):
    """No-JS fallback for the schedule presets (with JS the buttons only fill the grid)."""
    child = access.get_child_for(db, parent, child_id, write=True)
    f = await form_fields(request)
    current = editable_part(policy_content(latest_policy_row(db, child.id)))
    try:
        current["schedule"] = apply_preset(current["schedule"], first(f, "preset"))
    except ValueError as exc:
        raise ApiError(422, "invalid_request", vi_form_error(str(exc))) from exc
    save_policy_and_notify(db, settings, request.app.state.hub, request.app.state.session_factory, parent=parent,
                           child=child, editable=current, ip=client_ip(request, settings))
    return go(f"/children/{child.id}/policy", "saved")


@router.post("/children/{child_id}/policy/default-profile", dependencies=[CsrfDep])
def policy_default_profile(child_id: str, request: Request, parent: ParentOnly, db: DbDep, settings: SettingsDep):
    child = access.get_child_for(db, parent, child_id, write=True)
    save_policy_and_notify(db, settings, request.app.state.hub, request.app.state.session_factory, parent=parent,
                           child=child, editable=load_default_profile(settings), ip=client_ip(request, settings))
    return go(f"/children/{child.id}/policy", "saved")


# ------------------------------------------------------- reports / requests / audit
@router.get("/children/{child_id}/reports", response_class=HTMLResponse)
def reports_page(child_id: str, request: Request, account: Account, db: DbDep, settings: SettingsDep, days: int = 14):
    with_account(request, account)
    child = access.get_child_for(db, account, child_id)
    days = days if days in (7, 14, 30, 90) else 14
    row = latest_policy_row(db, child.id)
    idx = overview.rule_group_index(policy_content(row)["app_rules"]) if row else {}
    roll = rollup_rows(db, child, days, utcnow().date())
    return render(request, "reports.html", {"child": child, "r": build_report(db, child, utcnow().date(), days),
                                            "requests": request_list(db, child, None, 30), "days": days,
                                            "app_groups": idx, "group_share": overview.group_share(roll, idx),
                                            "retention_days": settings.retention_days,
                                            "fmt": ag.format_duration, "pending_count": pending_count(db, child)})


@router.get("/children/{child_id}/export.csv")
def export_csv(child_id: str, account: Account, db: DbDep):
    child = access.get_child_for(db, account, child_id)
    text = ag.rollups_to_csv(rollup_rows(db, child, 90, utcnow().date()))
    return PlainTextResponse(text, media_type="text/csv",
                             headers={"Content-Disposition": 'attachment; filename="openguard-export.csv"'})


@router.get("/children/{child_id}/requests", response_class=HTMLResponse)
def requests_page(child_id: str, request: Request, account: Account, db: DbDep):
    with_account(request, account)
    child = access.get_child_for(db, account, child_id)
    return render(request, "requests.html", {"child": child, "requests": request_list(db, child, None, 100),
                                             "pending_count": pending_count(db, child)})


@router.post("/requests/{request_id}/decision", response_class=HTMLResponse, dependencies=[CsrfDep])
async def decision(request_id: str, request: Request, parent: ParentOnly, db: DbDep, settings: SettingsDep):
    with_account(request, parent)
    req = access.get_request_for(db, parent, request_id, write=True)
    child = access.get_child_for(db, parent, req.child_id, write=True)
    f = await form_fields(request)
    minutes = int(first(f, "minutes")) if first(f, "minutes").isdigit() else None
    row = decide_request(db, settings, request.app.state.hub, request.app.state.session_factory, parent=parent, child=child,
                         req=req, approve=first(f, "decision") == "approve", reply=first(f, "reply"),
                         minutes=minutes, ip=client_ip(request, settings))
    if is_htmx(request):
        return render(request, "partials/request_row.html", {"r": row, "child": child})
    return go(f"/children/{child.id}/requests", "decided")


@router.get("/children/{child_id}/audit", response_class=HTMLResponse)
def audit_page(child_id: str, request: Request, account: Account, db: DbDep):
    with_account(request, account)
    child = access.get_child_for(db, account, child_id)
    rows = db.scalars(access.audit_visible_stmt(account, child).order_by(Audit.ts.desc(), Audit.id.desc()).limit(200))
    return render(request, "audit.html", {"child": child, "rows": [audit_to_dict(r, for_child=account.role == "child_view") for r in rows],
                                          "pending_count": pending_count(db, child) if account.role == "parent" else 0})


# ------------------------------------------------------------------ child area
def child_area(request: Request, account: Account, db, child: Child, preview: bool) -> HTMLResponse:
    report = build_report(db, child, utcnow().date(), 7)
    devs = access.devices_for_child(db, child)
    remaining = next((d.last_remaining_seconds for d in devs if d.last_remaining_seconds is not None), None)
    log = db.scalars(select(Audit).where(Audit.child_id == child.id, Audit.visible_to_child.is_(True))
                     .order_by(Audit.ts.desc(), Audit.id.desc()).limit(100))
    rows = [audit_to_dict(r, for_child=True) for r in log]
    today_blocks = report["blocks"]["per_day"].get(utcnow().date().isoformat(), 0)
    prow = latest_policy_row(db, child.id)
    ov = overview.today_overview(policy_content(prow) if prow else None, rollup_rows(db, child, 1, utcnow().date()), utcnow(), remaining)
    return render(request, "child_home.html", {"child": child, "r": report, "remaining": remaining, "log": rows, "ov": ov,
                                               "preview": preview, "fmt": ag.format_duration, "today_blocks": today_blocks,
                                               "retention_days": request.app.state.settings.retention_days})


@router.get("/child", response_class=HTMLResponse)
def child_home(request: Request, account: Account, db: DbDep):
    with_account(request, account)
    if account.role != "child_view" or not account.child_id:
        return go(home_for(account))
    return child_area(request, account, db, access.get_child_for(db, account, account.child_id), False)


@router.get("/children/{child_id}/as-child", response_class=HTMLResponse)
def child_preview(child_id: str, request: Request, account: Account, db: DbDep):
    """Parents can see exactly what their child sees."""
    with_account(request, account)
    return child_area(request, account, db, access.get_child_for(db, account, child_id), True)


@router.get("/what-is-recorded", response_class=HTMLResponse)
def what_is_recorded(request: Request, account: Account):
    with_account(request, account)
    return render(request, "recorded.html", {"retention_days": request.app.state.settings.retention_days})


# ----------------------------------------------------------------- account/2FA
@router.get("/account", response_class=HTMLResponse)
def account_page(request: Request, account: Account):
    with_account(request, account)
    return render(request, "account.html", {"setup": None, "error": None})


@router.post("/account/totp/setup", response_class=HTMLResponse, dependencies=[CsrfDep])
def totp_setup(request: Request, parent: ParentOnly, db: DbDep, settings: SettingsDep):
    with_account(request, parent)
    secret = totp.new_secret()
    parent.totp_secret_enc = crypto.seal(settings.master_key, secret.encode("ascii"), b"totp:" + parent.id.encode())
    parent.totp_enabled = False
    db.commit()
    return render(request, "account.html", {"setup": {"secret": secret, "uri": totp.provisioning_uri(secret, parent.login)},
                                            "error": None})


@router.post("/account/totp/enable", response_class=HTMLResponse, dependencies=[CsrfDep])
async def totp_enable(request: Request, parent: ParentOnly, db: DbDep, settings: SettingsDep):
    with_account(request, parent)
    f = await form_fields(request)
    secret = (crypto.unseal(settings.master_key, parent.totp_secret_enc, b"totp:" + parent.id.encode()).decode()
              if parent.totp_secret_enc else None)
    if secret is None or not totp.verify(secret, first(f, "code")):
        return render(request, "account.html", {"setup": {"secret": secret, "uri": totp.provisioning_uri(secret, parent.login)}
                                                if secret else None, "error": "Mã không đúng."}, 422)
    parent.totp_enabled = True
    db.commit()
    return go("/account", "totp_on")


@router.post("/account/totp/disable", response_class=HTMLResponse, dependencies=[CsrfDep])
async def totp_disable(request: Request, parent: ParentOnly, db: DbDep, settings: SettingsDep):
    with_account(request, parent)
    f = await form_fields(request)
    secret = (crypto.unseal(settings.master_key, parent.totp_secret_enc, b"totp:" + parent.id.encode()).decode()
              if parent.totp_secret_enc else None)
    if not parent.totp_enabled or secret is None or not totp.verify(secret, first(f, "code")):
        return render(request, "account.html", {"setup": None, "error": "Mã không đúng."}, 422)
    parent.totp_enabled, parent.totp_secret_enc = False, None
    db.commit()
    return go("/account", "totp_off")


# ----------------------------------------------------------------------- admin
@router.get("/admin", response_class=HTMLResponse)
def admin_page(request: Request, account: Account, db: DbDep):
    with_account(request, account)
    if account.role != "admin":
        raise ApiError(403, "forbidden", "Chỉ dành cho quản trị viên.")
    stats = {"parents": db.scalar(select(func.count()).select_from(Parent).where(Parent.role == "parent")),
             "children": db.scalar(select(func.count()).select_from(Child)),
             "devices": db.scalar(select(func.count()).select_from(Device).where(Device.revoked_at.is_(None)))}
    return render(request, "admin.html", {"stats": stats})


@router.post("/admin/purge", dependencies=[CsrfDep])
def admin_purge(account: Account, settings: SettingsDep, db: DbDep):
    if account.role != "admin":
        raise ApiError(403, "forbidden", "Chỉ dành cho quản trị viên.")
    purge_old_data(db, days=settings.retention_days, audit_days=settings.audit_retention_days)
    return go("/admin", "purged")
