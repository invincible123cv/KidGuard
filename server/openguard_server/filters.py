"""Jinja filters (framework-free so templates can be render-tested without FastAPI).
Presentation only: Vietnamese duration (1g 45p), dates and day labels for the dashboard."""
from __future__ import annotations

import datetime as _dt
import re

from .timeutil import to_iso

WEEKDAYS_VI = ("T2", "T3", "T4", "T5", "T6", "T7", "CN")      # Monday .. Sunday


def fmt_dt(value) -> str:
    """UTC timestamps as dd/mm/yyyy HH:MM (UTC)."""
    return value.strftime("%d/%m/%Y %H:%M (UTC)") if value else "-"


def fmt_dur(seconds) -> str:
    """Seconds -> '1g 45p', '2g', '15p' (g = giờ, p = phút). Minutes are zero-padded when hours are shown."""
    total = max(0, int(seconds or 0))
    h, rem = divmod(total, 3600)
    m = rem // 60
    if h and m:
        return f"{h}g {m:02d}p"
    if h:
        return f"{h}g"
    return f"{m}p"


def _as_date(value) -> _dt.date | None:
    if isinstance(value, _dt.datetime):
        return value.date()
    if isinstance(value, _dt.date):
        return value
    try:
        return _dt.date.fromisoformat(str(value)[:10])
    except ValueError:
        return None


def weekday_vi(value) -> str:
    """'2026-11-28' -> 'T7'."""
    d = _as_date(value)
    return WEEKDAYS_VI[d.weekday()] if d else ""


def is_weekend(value) -> bool:
    d = _as_date(value)
    return bool(d and d.weekday() >= 5)


def day_short(value) -> str:
    """'2026-11-28' -> '28/11'."""
    d = _as_date(value)
    return f"{d.day:02d}/{d.month:02d}" if d else str(value)


def initials(name) -> str:
    """'Nguyễn Văn An' -> 'NA', 'An' -> 'AN' (first letter of first and last word)."""
    words = str(name or "").split()
    if not words:
        return "?"
    letters = words[0][0] + words[-1][0] if len(words) > 1 else words[0][:2]
    return letters.upper()


CATEGORY_VI = {"education": "Giáo dục & học liệu", "entertainment": "Giải trí", "social": "Mạng xã hội", "games": "Game",
               "age_inappropriate": "Nội dung không phù hợp lứa tuổi", "uncategorised": "Chưa phân loại"}
STATE_VI = {"ok": "Đang hoạt động", "locked_quota": "Đã khóa: hết thời gian", "locked_schedule": "Đã khóa: ngoài khung giờ",
            "locked_parent": "Phụ huynh đã khóa", "paused": "Đang tạm dừng quy tắc", "unmanaged": "Chưa được quản lý",
            "offline_expired": "Mất kết nối quá hạn (quy tắc đã dừng)"}
REQUEST_STATUS_VI = {"pending": "Đang chờ", "approved": "Đã duyệt", "denied": "Đã từ chối"}
_ACTION_VI = {"block": "chặn", "allow": "cho phép"}
_WORDS_VI = {"on": "bật", "off": "tắt"}


def category_vi(value) -> str:
    return CATEGORY_VI.get(str(value), str(value).replace("_", " ").capitalize())


def state_vi(value) -> str:
    return STATE_VI.get(str(value), str(value)) if value else "Chưa kết nối"


def request_status_vi(value) -> str:
    return REQUEST_STATUS_VI.get(str(value), str(value))


def command_vi(cmd, minutes=None) -> str:
    """Remote command name for the latency table."""
    names = {"lock": "Khóa máy", "unlock": "Mở khóa", "pause": "Tạm dừng quy tắc", "resume": "Tiếp tục quy tắc",
             "policy_changed": "Cập nhật quy tắc", "wipe_cache": "Xóa dữ liệu trên máy", "revoke": "Gỡ máy tính"}
    if cmd == "add_minutes":
        return f"Thêm {minutes} phút" if minutes else "Thêm giờ"
    label = names.get(str(cmd), str(cmd))
    return f"{label} ({minutes} phút)" if minutes and cmd == "pause" else label


_AUDIT_EXACT = {
    "Parent locked the computer": "Phụ huynh đã khóa máy tính", "Parent unlocked the computer": "Phụ huynh đã mở khóa máy tính",
    "Parent turned the rules back on": "Phụ huynh đã bật lại quy tắc", "Rules updated": "Đã cập nhật quy tắc",
    "Data on this computer was deleted": "Dữ liệu trên máy tính này đã bị xóa", "This computer was removed": "Máy tính này đã được gỡ",
    "Rules created": "Đã tạo quy tắc", "Saved without changes": "Đã lưu, không có thay đổi", "App time budgets changed": "Đã đổi ngân sách thời gian theo nhóm ứng dụng",
    "Always-allowed list changed": "Đã đổi danh sách luôn cho phép", "Pairing code created": "Đã tạo mã ghép nối",
    "All recorded data about this child was deleted": "Toàn bộ dữ liệu ghi nhận về con đã bị xóa", "Profile edited": "Đã sửa hồ sơ",
    "Failed login": "Đăng nhập thất bại", "Account created": "Đã tạo tài khoản", "Logged in": "Đã đăng nhập",
    "Two-factor enabled": "Đã bật đăng nhập hai bước", "Two-factor disabled": "Đã tắt đăng nhập hai bước",
    "Refresh token reuse detected; device revoked": "Phát hiện dùng lại mã làm mới; máy tính đã bị gỡ",
}
_AUDIT_PATTERNS = (
    (r"Parent added (\d+) more minutes", lambda m: f"Phụ huynh đã thêm {m[1]} phút"),
    (r"Parent paused the rules for (\d+) minutes", lambda m: f"Phụ huynh đã tạm dừng quy tắc {m[1]} phút"),
    (r"(Weekday|Weekend) limit: (\d+) -> (\d+) min",
     lambda m: f"Giới hạn {'ngày đi học' if m[1] == 'Weekday' else 'cuối tuần'}: {m[2]} -> {m[3]} phút"),
    (r"Allowed hours changed \((\d+) half-hour slots\)", lambda m: f"Đã đổi khung giờ được phép ({m[1]} ô 30 phút)"),
    (r"App rule added: (.+) \((block|allow)\)", lambda m: f"Đã thêm quy tắc ứng dụng: {m[1]} ({_ACTION_VI[m[2]]})"),
    (r"App rule removed: (.+)", lambda m: f"Đã xóa quy tắc ứng dụng: {m[1]}"),
    (r"App rule changed: (.+)", lambda m: f"Đã sửa quy tắc ứng dụng: {m[1]}"),
    (r"Website rule added: (.+) \((block|allow)\)", lambda m: f"Đã thêm quy tắc website: {m[1]} ({_ACTION_VI[m[2]]})"),
    (r"Website rule removed: (.+)", lambda m: f"Đã xóa quy tắc website: {m[1]}"),
    (r"Website rule changed: (.+) \((block|allow) -> (block|allow)\)",
     lambda m: f"Đã sửa quy tắc website: {m[1]} ({_ACTION_VI[m[2]]} -> {_ACTION_VI[m[3]]})"),
    (r"Category (\w+): (\w+) -> (\w+)",
     lambda m: f"Danh mục {category_vi(m[1])}: {_ACTION_VI.get(m[2], m[2])} -> {_ACTION_VI.get(m[3], m[3])}"),
    (r"Safe search: (on|off)", lambda m: f"SafeSearch: {_WORDS_VI[m[1]]}"),
    (r"Block private DNS: (on|off)", lambda m: f"Chặn DNS riêng (DoH): {_WORDS_VI[m[1]]}"),
    (r"Offline expiry: (\d+) -> (\d+) days", lambda m: f"Hạn mất kết nối: {m[1]} -> {m[2]} ngày"),
    (r"Time zone: (.+) -> (.+)", lambda m: f"Múi giờ: {m[1]} -> {m[2]}"),
    (r"Computer '(.+)' was paired with the parent's consent", lambda m: f"Máy tính '{m[1]}' đã được ghép nối với sự đồng ý của phụ huynh"),
    (r"Computer '(.+)' was removed", lambda m: f"Máy tính '{m[1]}' đã được gỡ"),
    (r"Computer '(.+)' was uninstalled by the parent", lambda m: f"Phụ huynh đã gỡ cài đặt trên máy tính '{m[1]}'"),
    (r"Profile created for (.+)", lambda m: f"Đã tạo hồ sơ cho {m[1]}"),
    (r"Read-only login '(.+)' created for (.+)", lambda m: f"Đã tạo tài khoản chỉ-xem '{m[1]}' cho {m[2]}"),
    (r"Profile '(.+)' and all its data deleted", lambda m: f"Đã xóa hồ sơ '{m[1]}' và toàn bộ dữ liệu"),
    (r"Request \((more_time|domain)(?: (.+))?\) (pending|approved|denied)",
     lambda m: f"Yêu cầu ({'thêm giờ' if m[1] == 'more_time' else 'mở chặn'}{' ' + m[2] if m[2] else ''}): {request_status_vi(m[3]).lower()}"),
)


def audit_vi(summary) -> str:
    """Display-only Vietnamese version of a stored (English) audit summary. Stored rows and the JSON API stay unchanged;
    anything not recognised is shown as stored."""
    text = str(summary or "")
    parts = []
    for piece in text.split("; "):
        if piece in _AUDIT_EXACT:
            parts.append(_AUDIT_EXACT[piece])
            continue
        for pattern, fn in _AUDIT_PATTERNS:
            m = re.fullmatch(pattern, piece)
            if m:
                parts.append(fn(m))
                break
        else:
            parts.append(piece)
    return "; ".join(parts)


GROUP_LABELS = {"games": "Game", "game": "Game", "study": "Học tập", "education": "Học tập", "learning": "Học tập",
                "entertainment": "Giải trí", "fun": "Giải trí", "video": "Giải trí", "browser": "Trình duyệt"}


def group_label(raw: str | None) -> str:
    key = (raw or "").strip()
    return GROUP_LABELS.get(key.lower(), key[:1].upper() + key[1:]) if key else "Khác"


def group_tone(raw: str | None) -> str:
    """Colour tone of a group's icon tile: study | fun | game | web (default)."""
    k = (raw or "").lower()
    if any(w in k for w in ("game", "trò chơi")):
        return "game"
    if any(w in k for w in ("study", "educ", "learn", "học", "hoc")):
        return "study"
    if any(w in k for w in ("fun", "enter", "video", "giải trí", "giai tri", "social")):
        return "fun"
    return "web"


def install(env) -> None:
    env.filters["dt"] = fmt_dt
    env.filters["duration"] = fmt_dur
    env.filters["iso"] = to_iso
    env.filters["weekday_vi"] = weekday_vi
    env.filters["is_weekend"] = is_weekend
    env.filters["day_short"] = day_short
    env.filters["initials"] = initials
    env.filters["category_vi"] = category_vi
    env.filters["state_vi"] = state_vi
    env.filters["request_status_vi"] = request_status_vi
    env.filters["command_vi"] = command_vi
    env.filters["audit_vi"] = audit_vi
    env.filters["group_tone"] = group_tone
    env.filters["group_label"] = group_label
