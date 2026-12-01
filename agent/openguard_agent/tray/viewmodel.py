"""Pure functions turning the service's state into what the tray shows (unit-tested; no tkinter here)."""
from __future__ import annotations

from typing import Any, Dict, List, Set

from .. import messages as M


def summarize(st: Dict[str, Any]) -> Dict[str, Any]:
    state = st.get("state", "unmanaged")
    remaining = st.get("remaining_seconds")
    quota = st.get("quota_seconds") or 0
    used = st.get("used_seconds") or 0
    progress = min(1.0, used / quota) if quota else 0.0
    out: Dict[str, Any] = {"visible": True, "time": M.clock_text(remaining), "progress": progress, "color": "ok",
                           "headline": "", "detail": "", "footer": "", "can_ask": True}
    if st.get("unmanaged_reason"):
        out.update(time="--:--:--", color="info", headline="This computer is not managed any more.", detail=M.UNENROLLED_TEXT, can_ask=False)
    elif not st.get("managed_session", True):
        out.update(visible=False, headline="This account is not monitored.")
    elif state == "offline_expired":
        out.update(time="--:--:--", color="info", headline="Rules are paused.", detail=M.EXPIRED_TEXT, can_ask=False)
    elif state == "paused":
        out.update(time="free", color="info", headline=f"Your parent paused the rules ({st.get('paused_minutes', 0)} min left).")
    elif state.startswith("locked_"):
        out.update(time="0:00:00", color="block", headline="Time is over for now.", detail=st.get("reason_text", ""))
    elif state == "ok":
        if remaining is None:
            out.update(time="no limit", headline="No time limit right now.")
        else:
            lim = "your schedule ends soon" if st.get("limiting") == "schedule" else "your screen time for today"
            out.update(headline=f"Time left until {lim}:", color="warn" if remaining <= 600 else "ok")
    else:
        out.update(time="--:--:--", color="info", headline="Starting...")
    footer = []
    if st.get("set_by") and not st.get("unmanaged_reason"):
        footer.append(f"Rules set by {st['set_by']}.")
    if st.get("offline") and not st.get("offline_expired"):
        footer.append("Not connected to your parent's server - the rules still work.")
    if st.get("clock_suspect"):
        footer.append("The computer's clock was changed. Your time is still counted correctly.")
    out["footer"] = " ".join(footer)
    return out


def new_notifications(st: Dict[str, Any], shown: Set[int]) -> List[Dict[str, Any]]:
    return [n for n in st.get("notifications", []) if n["id"] not in shown]


def rule_change_lines(st: Dict[str, Any]) -> List[str]:
    lines = []
    for r in st.get("rule_changes", []):
        when = (r.get("ts") or "")[:16].replace("T", " ")
        by = f" - {r['by']}" if r.get("by") else ""
        lines.append(f"{when}  {r.get('summary', '')}{by}")
    return lines or ["No rule changes yet."]
