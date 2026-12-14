"""Read-only dashboard numbers (framework-free)."""
from datetime import datetime

from openguard_server import filters
from openguard_server.schemas_core import builtin_default_editable
from openguard_server.services import overview


def content(**over):
    c = builtin_default_editable()
    c["timezone"] = "Asia/Ho_Chi_Minh"
    c["quota"] = {"weekday_minutes": 120, "weekend_minutes": 180}
    c["schedule"] = ["0" * 12 + "1" * 30 + "0" * 6] * 7                       # 06:00-21:00 every day
    c["app_rules"] = [{"name": "Minecraft", "sha256": [], "exe_names": ["javaw.exe"], "action": "allow", "group": "games", "reason": ""},
                      {"name": "Toan", "sha256": [], "exe_names": [], "action": "allow", "group": None, "reason": ""}]
    c["app_budgets"] = [{"group": "games", "minutes": 60}]
    c.update(over)
    return c


# 2026-11-27 is a Friday; 03:00 UTC = 10:00 in Ho Chi Minh City (inside 06:00-21:00)
NOW_OPEN = datetime(2026, 11, 27, 3, 0)
NOW_CLOSED = datetime(2026, 11, 27, 18, 0)          # 01:00 next day locally


def test_today_overview_quota_ranges_and_status():
    ov = overview.today_overview(content(), [], NOW_OPEN)
    assert ov["quota_today_minutes"] == 120 and ov["ranges"] == ["06:00-21:00"] and ov["status"] == "Đang mở"
    sat = overview.today_overview(content(), [], datetime(2026, 11, 28, 3, 0))
    assert sat["quota_today_minutes"] == 180
    assert overview.today_overview(content(), [], NOW_CLOSED)["status"] == "Ngoài giờ"
    assert overview.today_overview(content(), [], NOW_OPEN, remaining_seconds=300)["status"] == "Sắp hết"


def test_today_overview_closed_all_day_and_missing_policy():
    c = content(schedule=["0" * 48] * 7)
    ov = overview.today_overview(c, [], NOW_OPEN)
    assert ov["closed_all_day"] and ov["ranges"] == [] and ov["status"] == "Ngoài giờ"
    assert overview.today_overview(None, [], NOW_OPEN) == {}


def test_budgets_use_group_of_apps_by_name_or_exe():
    roll = [dict(day="2026-11-27", type="app_stop", subject="javaw.exe", count=1, seconds=2700),
            dict(day="2026-11-27", type="app_stop", subject="Toan", count=1, seconds=9999),
            dict(day="2026-11-27", type="domain_query", subject="a.com", count=5, seconds=0)]
    g = overview.today_overview(content(), roll, NOW_OPEN)["groups"][0]
    assert (g["label"], g["limit_minutes"], g["used_seconds"], g["left_seconds"]) == ("Game", 60, 2700, 900)
    assert g["status"] == "Còn 15p" and g["status_class"] == "is-low" and g["tone"] == "game"
    over = overview.today_overview(content(), [dict(roll[0], seconds=4000)], NOW_OPEN)["groups"][0]
    assert over["status"] == "Hết giờ" and over["left_seconds"] == 0


def test_group_share_hidden_without_groups_and_has_other_bucket():
    idx = overview.rule_group_index(content()["app_rules"])
    roll = [dict(type="app_stop", subject="Minecraft", count=1, seconds=600), dict(type="app_stop", subject="Notepad", count=1, seconds=400)]
    share = overview.group_share(roll, idx)
    assert [(s["label"], s["pct"]) for s in share] == [("Game", 60), ("Khác", 40)]
    assert overview.group_share(roll, {}) == []


def test_audit_summaries_translate_for_display_only():
    f = filters.audit_vi
    assert f("Weekday limit: 120 -> 75 min; Category games: block -> allow") == "Giới hạn ngày đi học: 120 -> 75 phút; Danh mục Game: chặn -> cho phép"
    assert f("Parent added 15 more minutes") == "Phụ huynh đã thêm 15 phút"
    assert f("Computer 'PC-1' was removed") == "Máy tính 'PC-1' đã được gỡ"
    assert f("Something we do not know") == "Something we do not know"
    assert filters.state_vi("locked_quota") == "Đã khóa: hết thời gian" and filters.state_vi(None) == "Chưa kết nối"
    assert filters.command_vi("add_minutes", 15) == "Thêm 15 phút" and filters.request_status_vi("denied") == "Đã từ chối"
