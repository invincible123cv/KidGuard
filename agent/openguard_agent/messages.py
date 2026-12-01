"""Child-facing wording (short, plain, no jargon).  Used by the tray, notifications and the block page.
Principle NT4: the child always learns WHAT happened, WHY, and WHO set the rule."""
from __future__ import annotations

from datetime import datetime
from typing import Optional


def minutes_text(seconds: Optional[int]) -> str:
    if seconds is None:
        return "no limit"
    s = max(0, int(seconds))
    h, m = divmod(s // 60, 60)
    if h:
        return f"{h} h {m} min"
    if s >= 60:
        return f"{s // 60} min"
    return f"{s} s"


def clock_text(seconds: Optional[int]) -> str:
    if seconds is None:
        return "--:--:--"
    s = max(0, int(seconds))
    return f"{s // 3600:d}:{(s % 3600) // 60:02d}:{s % 60:02d}"


def next_allowed_text(dt: Optional[datetime], now: datetime) -> str:
    if dt is None:
        return ""
    when = dt.strftime("%H:%M")
    if dt.date() != now.date():
        when += " tomorrow" if (dt.date() - now.date()).days == 1 else f" on {dt.strftime('%A')}"
    return when


def lock_reason(state: str, set_by: str = "", next_allowed: str = "") -> str:
    who = f" {set_by} set this rule." if set_by else ""
    if state == "locked_quota":
        return f"Your screen time for today is used up.{who} Tomorrow you get a fresh start."
    if state == "locked_schedule":
        again = f" You can use the computer again at {next_allowed}." if next_allowed else ""
        return f"The computer is resting now.{again}{who}"
    if state == "locked_parent":
        return f"Your parent locked the computer.{who}"
    return ""


def warning_text(kind: str, minutes: int) -> str:
    what = "screen time" if kind == "quota" else "computer time (the schedule)"
    if minutes <= 1:
        return f"1 minute left of your {what}. Please save your work now - the computer will lock in 60 seconds."
    return f"{minutes} minutes left of your {what}."


STARTUP_TITLE = "OpenGuard Kids is running"
STARTUP_TEXT = ("OpenGuard Kids is on this computer. It helps your parent keep your screen time fair.\n"
                "It can see which apps you use and which website NAMES you visit - never passwords, messages, pictures or what you type.\n"
                "You can see everything it knows in the OpenGuard window.")
UNENROLLED_TEXT = "This computer is not managed by OpenGuard Kids any more. Nothing is blocked or recorded."
EXPIRED_TEXT = ("OpenGuard Kids could not reach your parent's server for a long time, so the rules are paused and nothing is recorded. "
                "They start again when it is reachable.")
