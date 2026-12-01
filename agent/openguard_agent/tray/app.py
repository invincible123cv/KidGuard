"""The tray program (tkinter, ships with Python on Windows).

Always visible: the window can be minimised but stays in the taskbar; an optional notification-area icon is added when
`pystray` + Pillow are installed.  The service never trusts anything this program reports (idle/lock state is read by the
service itself); it only learns that the tray is alive.
"""
from __future__ import annotations

import getpass
import logging
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, Optional, Set

from ..ipc.client import IpcClient, IpcUnavailable
from . import strings
from .viewmodel import new_notifications, rule_change_lines, summarize

log = logging.getLogger("openguard.tray")

try:
    import tkinter as tk
    from tkinter import messagebox, ttk
    HAVE_TK = True
except Exception:                                    # pragma: no cover
    HAVE_TK = False


class TrayApp:
    def __init__(self, data_dir: Path) -> None:
        self.ipc = IpcClient(data_dir)
        self.user = getpass.getuser()
        self.shown: Set[int] = set()
        self.state: Dict[str, Any] = {}
        self.root = tk.Tk()
        self.root.title("OpenGuard Kids")
        self.root.geometry("360x300")
        self.root.minsize(340, 280)
        self.root.protocol("WM_DELETE_WINDOW", self.root.iconify)      # closing only minimises: it must stay visible
        style = ttk.Style(self.root)
        style.configure("Big.TLabel", font=("Segoe UI", 28, "bold"))
        style.configure("Head.TLabel", font=("Segoe UI", 11))
        self._build()
        self._icon = self._start_pystray()
        self.root.after(200, self.poll)

    # ------------------------------------------------------------------ layout
    def _build(self) -> None:
        f = ttk.Frame(self.root, padding=14)
        f.pack(fill="both", expand=True)
        self.head = ttk.Label(f, text="Starting...", style="Head.TLabel", wraplength=320)
        self.head.pack(anchor="w")
        self.time = ttk.Label(f, text="--:--:--", style="Big.TLabel")
        self.time.pack(anchor="w", pady=(2, 6))
        self.bar = ttk.Progressbar(f, maximum=100)
        self.bar.pack(fill="x")
        self.detail = ttk.Label(f, text="", wraplength=320, justify="left")
        self.detail.pack(anchor="w", pady=(8, 4))
        for text, cmd in (("Ask for more time", self.ask_more_time), ("I think a page was blocked by mistake", self.report_mistake),
                          ("What changed? (rules log)", self.show_rules), ("What does this program know about me?", self.show_record)):
            ttk.Button(f, text=text, command=cmd).pack(fill="x", pady=2)
        bottom = ttk.Frame(f)
        bottom.pack(fill="x", side="bottom", pady=(8, 0))
        self.footer = ttk.Label(bottom, text="", wraplength=250, foreground="#555")
        self.footer.pack(side="left", anchor="w")
        ttk.Button(bottom, text="Parent...", command=self.parent_uninstall).pack(side="right")

    # ------------------------------------------------------------------ polling
    def poll(self) -> None:
        try:
            self.ipc.tray_beat(self.user)
            st = self.ipc.state()
            self.state = st
            vm = summarize(st)
            if vm["visible"]:
                self.root.deiconify() if self.root.state() == "withdrawn" else None
                self.head.config(text=vm["headline"])
                self.time.config(text=vm["time"], foreground=strings.LEVEL_COLORS.get(vm["color"], "#000"))
                self.bar["value"] = vm["progress"] * 100
                self.detail.config(text=vm["detail"])
                self.footer.config(text=vm["footer"])
            else:
                self.root.withdraw()                      # a parent/other account: not monitored, nothing to show
            fresh = new_notifications(st, self.shown)
            for n in fresh:
                self.shown.add(n["id"])
                self.popup(n)
            if fresh:
                self.ipc.ack([n["id"] for n in fresh])
        except IpcUnavailable:
            self.head.config(text="The OpenGuard service is not running.")
            self.time.config(text="--:--:--", foreground="#b3261e")
        except Exception:
            log.exception("poll failed")
        self.root.after(1000, self.poll)

    # ------------------------------------------------------------------ pop-ups
    def popup(self, n: Dict[str, Any]) -> None:
        w = tk.Toplevel(self.root)
        w.title(n.get("title", "OpenGuard Kids"))
        w.attributes("-topmost", True)
        color = strings.LEVEL_COLORS.get({"block": "block", "warning": "warn"}.get(n.get("level", ""), "info"), "#2b59c3")
        f = ttk.Frame(w, padding=16)
        f.pack(fill="both", expand=True)
        tk.Label(f, text=n.get("title", ""), font=("Segoe UI", 12, "bold"), fg=color).pack(anchor="w")
        ttk.Label(f, text=n.get("text", ""), wraplength=360, justify="left").pack(anchor="w", pady=8)
        ttk.Button(f, text="OK", command=w.destroy).pack(anchor="e")
        w.update_idletasks()
        w.geometry(f"+{w.winfo_screenwidth() - w.winfo_width() - 24}+{w.winfo_screenheight() - w.winfo_height() - 72}")
        if n.get("level") == "warning":
            w.after(12000, lambda: w.winfo_exists() and w.destroy())

    # ------------------------------------------------------------------ actions
    def ask_more_time(self) -> None:
        try:
            r = self.ipc.request_more_time(15)
            messagebox.showinfo("OpenGuard Kids", r.get("message", ""))
        except IpcUnavailable:
            messagebox.showerror("OpenGuard Kids", "The OpenGuard service is not running.")

    def report_mistake(self) -> None:
        blocks = [b["what"] for b in self.state.get("recent_blocks", []) if b.get("kind") == "website"]
        win = tk.Toplevel(self.root)
        win.title("Blocked by mistake?")
        win.attributes("-topmost", True)
        f = ttk.Frame(win, padding=14)
        f.pack(fill="both")
        ttk.Label(f, text="Which website was blocked? (just the name, like example.com)", wraplength=320).pack(anchor="w")
        var = tk.StringVar(value=blocks[0] if blocks else "")
        box = ttk.Combobox(f, textvariable=var, values=blocks, width=40)
        box.pack(fill="x", pady=6)

        def send() -> None:
            try:
                r = self.ipc.request_unblock(var.get().strip())
                messagebox.showinfo("OpenGuard Kids", r.get("message", ""), parent=win)
                if r.get("ok"):
                    win.destroy()
            except IpcUnavailable:
                messagebox.showerror("OpenGuard Kids", "The OpenGuard service is not running.", parent=win)
        ttk.Button(f, text="Tell my parent", command=send).pack(anchor="e")

    def show_rules(self) -> None:
        win = tk.Toplevel(self.root)
        win.title("What changed? - rule changes by your parent")
        win.geometry("520x320")
        lb = tk.Listbox(win, font=("Segoe UI", 10))
        lb.pack(fill="both", expand=True, padx=8, pady=8)
        for line in rule_change_lines(self.state):
            lb.insert("end", line)
        for b in self.state.get("recent_blocks", []):
            lb.insert("end", f"(blocked) {b['what']}: {b['reason']}")

    def show_record(self) -> None:
        win = tk.Toplevel(self.root)
        win.title(strings.WHAT_I_RECORD_TITLE)
        win.geometry("480x460")
        f = ttk.Frame(win, padding=14)
        f.pack(fill="both", expand=True)
        tk.Label(f, text=strings.WHAT_I_RECORD_TITLE, font=("Segoe UI", 14, "bold")).pack(anchor="w", pady=(0, 8))
        for kind, text in strings.WHAT_I_RECORD:
            row = ttk.Frame(f)
            row.pack(fill="x", pady=3, anchor="w")
            tk.Label(row, text=strings.ICONS[kind], font=("Segoe UI Emoji", 12)).pack(side="left", anchor="n")
            ttk.Label(row, text=text, wraplength=400, justify="left", font=("Segoe UI", 11)).pack(side="left", padx=8)

    def parent_uninstall(self) -> None:
        win = tk.Toplevel(self.root)
        win.title("Parent: remove OpenGuard Kids")
        win.attributes("-topmost", True)
        f = ttk.Frame(win, padding=14)
        f.pack(fill="both")
        ttk.Label(f, text="A parent signs in to remove this program.\nThe removal is written to the activity log.", justify="left").pack(anchor="w")
        em, pw = tk.StringVar(), tk.StringVar()
        ttk.Label(f, text="Parent e-mail").pack(anchor="w", pady=(8, 0))
        ttk.Entry(f, textvariable=em, width=36).pack(fill="x")
        ttk.Label(f, text="Password").pack(anchor="w", pady=(6, 0))
        ttk.Entry(f, textvariable=pw, show="*", width=36).pack(fill="x")

        def go() -> None:
            try:
                r = self.ipc.uninstall(em.get().strip(), pw.get())
                pw.set("")
                messagebox.showinfo("OpenGuard Kids", r.get("message", ""), parent=win)
                if r.get("ok"):
                    win.destroy()
            except IpcUnavailable:
                messagebox.showerror("OpenGuard Kids", "The OpenGuard service is not running.", parent=win)
        ttk.Button(f, text="Remove", command=go).pack(anchor="e", pady=8)

    # ------------------------------------------------------------------ optional notification-area icon
    def _start_pystray(self):
        try:
            import pystray                              # type: ignore
            from PIL import Image, ImageDraw           # type: ignore
        except Exception:
            return None
        img = Image.new("RGB", (64, 64), "#2b59c3")
        ImageDraw.Draw(img).ellipse((14, 14, 50, 50), fill="white")
        menu = pystray.Menu(pystray.MenuItem("Open OpenGuard Kids", lambda: self.root.after(0, self.root.deiconify), default=True))
        icon = pystray.Icon("openguard", img, "OpenGuard Kids", menu)
        threading.Thread(target=icon.run, daemon=True).start()
        return icon

    def run(self) -> None:
        self.root.mainloop()


def main(data_dir: Path) -> int:
    if not HAVE_TK:
        print("tkinter is not available (it is included with the python.org Windows installer).", file=sys.stderr)
        return 1
    logging.basicConfig(level=logging.INFO)
    TrayApp(data_dir).run()
    return 0
