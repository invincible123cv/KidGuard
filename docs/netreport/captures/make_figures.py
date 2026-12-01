#!/usr/bin/env python3
"""Regenerates the figures used in the network report (needs matplotlib):

    python docs/netreport/captures/make_figures.py

m1_packet_flow.png       M1: who talks to whom when a name is resolved (drawn, not measured).
m1_decision_pipeline.png M1: the order of checks inside DNSProxy._handle (mirrors agent/openguard_agent/dns/proxy.py).
m6_trusted_clock.png     M6: OUTPUT OF THE REAL agent/openguard_agent/clock.py TrustedClock under simulated time
                         (scenario: the OS clock is set back 3 hours).  Simulation, not a Windows measurement.
"""
from __future__ import annotations

import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "docs" / "netreport" / "img"
sys.path.insert(0, str(ROOT / "agent"))
plt.rcParams["font.family"] = "DejaVu Sans"

BLUE, GREEN, RED, GREY, AMBER = "#2b59c3", "#2e8b57", "#c0392b", "#555555", "#d4a017"


def box(ax, x, y, w, h, text, fc="#eef3fb", ec=BLUE, fs=9, bold=False, tc="#14213d"):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.12", fc=fc, ec=ec, lw=1.4))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs, color=tc, fontweight="bold" if bold else "normal", linespacing=1.35)


def arrow(ax, x1, y1, x2, y2, text="", color=GREY, dy=0.12, fs=8, style="-|>", ls="-", ha="center"):
    ax.annotate("", xy=(x2, y2), xytext=(x1, y1), arrowprops=dict(arrowstyle=style, color=color, lw=1.5, ls=ls))
    if text:
        ax.text((x1 + x2) / 2, (y1 + y2) / 2 + dy, text, ha=ha, va="bottom", fontsize=fs, color=color)


def packet_flow():
    fig, ax = plt.subplots(figsize=(12.5, 9.0))
    ax.set_xlim(0, 12.5); ax.set_ylim(-1.9, 7.4); ax.axis("off")
    ax.text(6.25, 7.15, "Packet flow of one DNS lookup on the child's PC (loopback proxy)", ha="center", fontsize=13, fontweight="bold", color="#14213d")
    xs = {"app": 0.2, "stub": 3.2, "proxy": 6.4, "up": 10.0}
    w = {"app": 2.2, "stub": 2.2, "proxy": 2.9, "up": 2.3}
    titles = {"app": "Browser / app\n(child's session)", "stub": "Windows DNS Client\n(stub resolver + cache)", "proxy": "OpenGuard DNS proxy\n(service, 127.0.0.1:53 and [::1]:53)", "up": "Upstream resolver\n(the DNS servers saved\nbefore takeover)"}
    for k in xs:
        box(ax, xs[k], 5.85, w[k], 0.95, titles[k], fs=9, bold=True)
        ax.plot([xs[k] + w[k] / 2] * 2, [-0.75, 5.85], color="#9aa7c0", lw=1, ls="--")
    cx = {k: xs[k] + w[k] / 2 for k in xs}
    y = 5.35
    arrow(ax, cx["app"], y, cx["stub"], y, "1  getaddrinfo(\"www.example.org\")")
    y -= 0.55
    arrow(ax, cx["stub"], y, cx["proxy"], y, "2  UDP query A / AAAA / HTTPS  ->  127.0.0.1:53")
    y -= 0.2
    box(ax, xs["proxy"] - 0.2, y - 1.25, w["proxy"] + 0.4, 1.2, "3  decision pipeline\n(see next figure)\nexempt -> DoH list -> blocklist\n-> SafeSearch -> cache", fc="#fff8e1", ec=AMBER, fs=8.2)
    y -= 1.5
    ax.text(0.2, y + 0.05, "ALLOWED NAME", fontsize=9.5, fontweight="bold", color=GREEN)
    y -= 0.35
    arrow(ax, cx["proxy"], y, cx["up"], y, "4a  forward (same query; TCP if the client used TCP)", color=GREEN)
    y -= 0.5
    arrow(ax, cx["up"], y, cx["proxy"], y, "5a  answer (cached at the proxy: TTL 5 .. 300 s)", color=GREEN)
    y -= 0.5
    arrow(ax, cx["proxy"], y, cx["stub"], y, "6a  answer, transaction id restored", color=GREEN)
    y -= 0.5
    arrow(ax, cx["stub"], y, cx["app"], y, "7a  IP address  ->  browser connects to the real site", color=GREEN)
    y -= 0.55
    ax.text(0.2, y + 0.05, "BLOCKED NAME", fontsize=9.5, fontweight="bold", color=RED)
    y -= 0.35
    arrow(ax, cx["proxy"], y, cx["stub"], y, "4b  A = 127.0.0.1 | AAAA = ::1 | HTTPS = NODATA   (nothing sent upstream)", color=RED)
    y -= 0.5
    arrow(ax, cx["stub"], y, cx["app"], y, "5b  127.0.0.1  ->  browser connects to the local block page :80", color=RED)
    ax.text(cx["proxy"] + 0.1, y - 0.38, "event blocked_domain (host name only) queued", fontsize=7.8, color=RED)
    box(ax, 0.2, -1.75, 12.1, 0.85, "http://  ->  block page: which site, why (\"social media is turned off for you\"), who set the rule, and a button \"I think this was a mistake\".\n"
        "https://  ->  connection error plus a tray notification (a block page would need a forged certificate: rejected as too dangerous).", fc="#fdecea", ec=RED, fs=8.2)
    fig.savefig(OUT / "m1_packet_flow.png", dpi=170, bbox_inches="tight")
    plt.close(fig)


def pipeline():
    fig, ax = plt.subplots(figsize=(10.6, 8.0))
    ax.set_xlim(0, 10.6); ax.set_ylim(0, 8.0); ax.axis("off")
    ax.text(5.3, 7.75, "Order of checks in DNSProxy._handle (agent/openguard_agent/dns/proxy.py)", ha="center", fontsize=12, fontweight="bold", color="#14213d")
    steps = [
        ("not parseable / a response / opcode is not QUERY", "relay unchanged (never break the client)", GREY),
        ("enforcing() is false? (no policy, unmanaged user, paused,\noffline-expired, or not the child's session)", "forward unchanged, nothing logged", GREY),
        ("exempt list (OS updates, helplines, the parent's server)", "forward; never blocked, never logged", GREEN),
        ("DoH endpoint list or canary name (block_doh = true)", "answer NXDOMAIN", RED),
        ("blocklist.decide(): domain_rules (longest suffix, allow\nwins a tie) -> category -> default allow", "BLOCK: sinkhole answer\n+ blocked_domain event", RED),
        ("SafeSearch name (Google, Bing, DuckDuckGo, YouTube ...)", "CNAME to the enforcement host\n+ its A / AAAA records", AMBER),
        ("allowed: log domain_query (dedup 60 s)\n-> TTL cache -> upstream resolver", "cache hit or forwarded reply", GREEN),
    ]
    y, h, step = 6.85, 0.74, 1.02
    for i, (cond, res, col) in enumerate(steps):
        box(ax, 0.2, y - h / 2, 5.9, h, f"{i + 1}.  {cond}", fs=8.4)
        arrow(ax, 6.1, y, 6.55, y, "", color=col)
        box(ax, 6.55, y - h / 2, 3.85, h, res, fc="#ffffff", ec=col, fs=8.4, tc=col)
        if i < len(steps) - 1:
            ax.annotate("", xy=(3.15, y - step + h / 2 + 0.02), xytext=(3.15, y - h / 2 - 0.02), arrowprops=dict(arrowstyle="-|>", color=GREY, lw=1.2))
            ax.text(3.3, y - h / 2 - 0.14, "no match: next check", fontsize=7.2, color=GREY, va="center")
        y -= step
    ax.text(0.2, 0.12, "Any exception inside the handler: the query is forwarded unchanged (fail-open for connectivity - the child keeps internet).", fontsize=8, color=GREY)
    fig.savefig(OUT / "m1_decision_pipeline.png", dpi=170, bbox_inches="tight")
    plt.close(fig)


def trusted_clock():
    from openguard_agent.clock import TrustedClock
    wall, mono = [1_795_600_000.0], [1000.0]
    c = TrustedClock(wall=lambda: wall[0], mono=lambda: mono[0])
    start = wall[0]
    ts, os_t, tr_t, flags = [], [], [], []
    for sec in range(0, 301):
        if sec == 100:
            wall[0] -= 3 * 3600                       # the child sets the OS clock back 3 hours
        if sec == 200:
            wall[0] += 3 * 3600                       # ... and puts it back
        c.observe()
        ts.append(sec); os_t.append((wall[0] - start) / 3600); tr_t.append((c.now() - start) / 3600); flags.append(c.suspect)
        wall[0] += 1; mono[0] += 1
    fig, ax = plt.subplots(figsize=(8.6, 4.2))
    ax.plot(ts, os_t, color=RED, lw=2, label="OS wall clock (what the child controls)")
    ax.plot(ts, tr_t, color=BLUE, lw=2, ls="--", label="trusted_now = anchor_wall + (mono - anchor_mono)")
    ax.fill_between(ts, -3.4, 0.4, where=flags, color=AMBER, alpha=0.18, label="clock_suspect = true")
    ax.set_xlabel("real seconds since start of the simulation"); ax.set_ylabel("hours relative to the start")
    ax.set_title("Real TrustedClock code under simulated time: OS clock set back 3 h at t=100 s, restored at t=200 s\n(simulation of agent/openguard_agent/clock.py with controllable clocks - not a Windows measurement)", fontsize=9)
    ax.grid(alpha=0.3); ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.16), ncol=1, fontsize=8, frameon=False)
    fig.savefig(OUT / "m6_trusted_clock.png", dpi=170, bbox_inches="tight")
    plt.close(fig)


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    packet_flow(); pipeline(); trusted_clock()
    print("figures written to", OUT)
