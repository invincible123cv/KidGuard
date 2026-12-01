#!/usr/bin/env python3
"""Build BaoCao.docx (project report) from the repository.   python tools/build_baocao.py [--out BaoCao.docx]

Everything that has to come from the students' own VM (measurements, names, percentages, screenshots) is written as a yellow
'TO BE FILLED' marker.  Re-run this script after editing the content modules; or edit the .docx directly and delete the markers.
Needs python-docx and matplotlib (only for the architecture figure; if matplotlib is missing the figure is skipped).
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "tools" / "_baocao_assets"
NETIMG = ROOT / "docs" / "netreport" / "img"


def make_architecture_png(path: Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.patches import FancyBboxPatch

    fig, ax = plt.subplots(figsize=(11, 6.4), dpi=150)
    ax.set_xlim(0, 110); ax.set_ylim(0, 64); ax.axis("off")

    def box(x, y, w, h, text, fc="#eaf1fb", ec="#12355b", fs=8.5, bold=False):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.3,rounding_size=1.2", fc=fc, ec=ec, lw=1.2))
        ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs, fontweight="bold" if bold else "normal")

    def arrow(x1, y1, x2, y2, label="", color="#333", style="->", ls="-"):
        ax.annotate("", xy=(x2, y2), xytext=(x1, y1), arrowprops=dict(arrowstyle=style, color=color, lw=1.3, ls=ls))
        if label:
            ax.text((x1 + x2) / 2, (y1 + y2) / 2 + 1.1, label, ha="center", fontsize=7.2, color=color,
                    bbox=dict(fc="white", ec="none", pad=0.6))

    # trust-boundary regions
    ax.add_patch(FancyBboxPatch((1, 2), 62, 60, boxstyle="round,pad=0.2,rounding_size=1.5", fc="#fbfbfb", ec="#999", lw=1, ls="--"))
    ax.text(3, 59.6, "Child's Windows PC", fontsize=10, fontweight="bold", color="#555")
    ax.add_patch(FancyBboxPatch((68, 2), 41, 60, boxstyle="round,pad=0.2,rounding_size=1.5", fc="#fbfbfb", ec="#999", lw=1, ls="--"))
    ax.text(70, 59.6, "Parent's server (lab: same LAN / VM)", fontsize=10, fontweight="bold", color="#555")

    box(4, 45, 24, 9, "Child's apps and browser\n(standard user session)", fc="#fff6e0", ec="#b36b00")
    box(4, 29, 24, 9, "Tray window (tkinter)\nvisible to the child", fc="#fff6e0", ec="#b36b00")
    box(35, 41, 25, 14, "Agent service (SYSTEM)\nengine + trusted clock\nDNS proxy 127.0.0.1:53\napp control, block page", fc="#e5f4ea", ec="#1f7a3d", bold=True)
    box(35, 24, 25, 11, "Local store (SQLite)\nsealed secrets (AES-GCM, DPAPI)\nsigned policy, outbox", fc="#eaf1fb")
    box(35, 7, 25, 11, "Windows: WTS sessions,\nlock, ACLs, service recovery", fc="#f3eaf8", ec="#6a3d8f")
    box(72, 41, 33, 14, "FastAPI server\nREST + WebSocket\nsigning, audit, retention", fc="#e5f4ea", ec="#1f7a3d", bold=True)
    box(72, 24, 33, 11, "SQLite (SQLAlchemy)\nparents, children, devices, policies,\nevents, audit", fc="#eaf1fb")
    box(72, 7, 33, 11, "Dashboard (Jinja2 + HTMX)\nparent view / child read-only view", fc="#f3eaf8", ec="#6a3d8f")

    arrow(28, 49, 35, 49, "DNS queries / process starts")
    arrow(28, 33, 35, 44, "IPC 127.0.0.1\n+ token", color="#b36b00")
    arrow(47.5, 41, 47.5, 35, "")
    arrow(47.5, 24, 47.5, 18, "", ls=":")
    arrow(60, 49, 72, 49, "HTTPS (pinned cert)\nheartbeat, policy, events", color="#12355b")
    arrow(72, 45, 60, 45, "signed policy +\nsigned commands", color="#12355b")
    arrow(88.5, 41, 88.5, 35, "")
    arrow(88.5, 18, 88.5, 24, "")
    ax.text(88.5, 20.2, "parent browser (HTTPS)", fontsize=7, ha="center", color="#555")
    ax.text(55, 1, "Trust boundaries: child session | SYSTEM service | network | server DB", fontsize=7.5, ha="center", color="#555")
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=str(ROOT / "BaoCao.docx"))
    a = ap.parse_args()
    ASSETS.mkdir(exist_ok=True)
    arch = ASSETS / "architecture.png"
    try:
        make_architecture_png(arch)
    except Exception as e:  # noqa: BLE001
        print(f"WARNING: could not draw the architecture figure ({e})", file=sys.stderr)
    # figures from the network report are reused; copy under the assets dir so paths are uniform
    import shutil
    for n in ("m6_trusted_clock.png", "m1_decision_pipeline.png"):
        if (NETIMG / n).exists():
            shutil.copy(NETIMG / n, ASSETS / n)

    from baocao_lib import footer_page_numbers, new_document
    import baocao_content_a as A
    import baocao_content_b as B
    import baocao_content_c as C
    d = new_document()
    footer_page_numbers(d, "OpenGuard Kids - Project report")
    A.cover(d)
    A.introduction(d)
    A.requirements(d)
    A.architecture(d, ASSETS)
    C.deployment(d)
    A.protocol(d)
    C.data_model(d)
    C.api_summary(d)
    B.algorithms(d, ASSETS)
    C.scenarios(d)
    C.defense_notes(d)
    B.security(d)
    B.testing(d)
    B.network(d)
    B.limits(d)
    B.team(d)
    B.ai_statement(d)
    B.appendix(d)
    C.process(d)
    C.evidence(d)
    C.test_catalogue(d)
    C.qa(d)
    d.save(a.out)
    print(f"wrote {a.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
