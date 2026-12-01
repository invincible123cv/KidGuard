"""Shared helpers for the measurement tools (stdlib + the agent package from this repository)."""
from __future__ import annotations

import json
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "agent"))
CAPTURES = ROOT / "docs" / "netreport" / "captures"


def percentile(values, p):
    if not values:
        return float("nan")
    s = sorted(values)
    k = (len(s) - 1) * p / 100.0
    lo, hi = int(k), min(int(k) + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def summary(values):
    return {"n": len(values), "mean": statistics.fmean(values) if values else float("nan"),
            "p50": percentile(values, 50), "p95": percentile(values, 95),
            "min": min(values) if values else float("nan"), "max": max(values) if values else float("nan")}


def fmt(s, unit=""):
    return f"n={s['n']}  mean={s['mean']:.2f}{unit}  p50={s['p50']:.2f}{unit}  p95={s['p95']:.2f}{unit}  min={s['min']:.2f}{unit}  max={s['max']:.2f}{unit}"


def save_report(name: str, title: str, method: str, results: dict) -> Path:
    """Writes docs/netreport/captures/<name>_<timestamp>.md + .json so the numbers go straight into the report."""
    CAPTURES.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    (CAPTURES / f"{name}_{stamp}.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    lines = [f"# {title}", "", f"Run: {time.strftime('%Y-%m-%d %H:%M:%S')}  |  Python {sys.version.split()[0]}  |  {sys.platform}", "", "## Method", "", method, "", "## Results", ""]
    for k, v in results.items():
        if isinstance(v, dict) and "p50" in v:
            lines.append(f"* **{k}**: {fmt(v)}")
        else:
            lines.append(f"* **{k}**: {v}")
    p = CAPTURES / f"{name}_{stamp}.md"
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return p
