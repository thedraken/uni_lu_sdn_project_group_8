#!/usr/bin/env python3
"""
Compares the repeated runs of one batch made by run_all_tests.sh.

Usage: python3 compare_runs.py results/batch_<timestamp>

For every run it extracts the ping loss, whether and when the monitor detected and
isolated the switch, and how many alerts were raised before the attack started
(false alarms). It then writes into <batch>/comparison/:
  runs.csv       one row per run
  stats.csv      mean, standard deviation, min and max per test
  comparison.png ping loss and detection time of every run, per test
and prints the stats table.
"""
import csv
import re
import sys
from datetime import datetime
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

# Same palette as plot_results.py
SURFACE, INK, INK2, GRID = "#fcfcfb", "#0b0b0b", "#52514e", "#e4e3df"
BLUE, ORANGE = "#2a78d6", "#eb6834"

START_EVENTS = ("ATTACK_START", "BASELINE_START", "PROBE_START")
STOP_EVENTS = ("ATTACK_STOP", "BASELINE_STOP", "PROBE_STOP")
DETECT_RE = re.compile(r"ANOMALY (DROP|BABBLING_DATA)")
DROP_LOSS_RE = re.compile(r"ANOMALY DROP .* loss=([\d.]+)%")
ISOLATE_RE = re.compile(
    r"\| Isolated |was isolated on ports|BABBLING_ISOLATION_REQUESTED")

METRICS = ["ping_loss_pct", "detected", "detect_s", "isolated", "isolate_s",
           "loss_at_detection_pct", "false_alarms"]


def to_ts(ts):
    # attack.log uses ISO with offset, karaf uses "YYYY-MM-DDTHH:MM:SS,mmm" in UTC
    ts = ts.strip().replace(",", ".")
    if "+" not in ts[10:] and not ts.endswith("Z"):
        ts += "+00:00"
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


def read_info(d):
    info = {}
    for line in (d / "run_info.txt").read_text().splitlines():
        key, _, value = line.partition("=")
        info[key] = value
    return info


def attack_window(d):
    start = stop = None
    path = d / "attack.log"
    if not path.exists():
        return None, None
    for line in path.read_text().splitlines():
        parts = line.split(" ", 2)
        if len(parts) < 2:
            continue
        if parts[1] in START_EVENTS and start is None:
            start = to_ts(parts[0])
        elif parts[1] in STOP_EVENTS:
            stop = to_ts(parts[0])
    return start, stop


def monitor_events(d):
    """(timestamp, line) of every monitor log line that has a karaf timestamp"""
    path = d / "onos_monitor.log"
    if not path.exists():
        return []
    events = []
    for line in path.read_text(errors="replace").splitlines():
        head = line.split(" | ")[0]
        try:
            events.append((to_ts(head), line))
        except ValueError:
            continue
    return events


def ping_loss(d):
    path = d / "ping.log"
    if not path.exists():
        return None
    m = re.search(r"([\d.]+)% packet loss", path.read_text(errors="replace"))
    return float(m.group(1)) if m else None


def setup_run(d):
    info = read_info(d)
    start, _ = attack_window(d)
    row = {"run": info.get("run"), "suite": info.get("suite"),
           "topology": info.get("topology"), "test": info.get("test"),
           "status": info.get("status"), "ping_loss_pct": ping_loss(d),
           "directory": str(d)}
    is_baseline = "baseline" in (row["test"] or "")
    detect_t = isolate_t = loss = None
    false_alarms = 0
    for t, line in monitor_events(d):
        if DETECT_RE.search(line):
            # Any alert in a baseline, or before the attack starts, is a false alarm
            if is_baseline or start is None or t < start:
                false_alarms += 1
                continue
            if detect_t is None:
                detect_t = t
                m = DROP_LOSS_RE.search(line)
                loss = float(m.group(1)) if m else None
        if ISOLATE_RE.search(
                line) and isolate_t is None and start is not None and t >= start:
            isolate_t = t
    row["detected"] = detect_t is not None
    row["detect_s"] = detect_t - start if detect_t else None
    row["isolated"] = isolate_t is not None
    row["isolate_s"] = isolate_t - start if isolate_t else None
    row["loss_at_detection_pct"] = loss
    row["false_alarms"] = false_alarms
    return row


def redirect_runs(d, run):
    rows = []
    for mode in ("baseline", "attack"):
        path = d / mode / "metrics.csv"
        if not path.exists():
            continue
        with open(path) as fh:
            metrics = next(csv.DictReader(fh))

        def num(key):
            value = metrics.get(key)
            try:
                return float(value)
            except (TypeError, ValueError):
                return None

        detected = metrics.get("detected") == "True"
        rows.append({
            "run": run, "suite": "redirect", "topology": "redirect",
            "test": f"redirect_{mode}", "status": "0",
            "ping_loss_pct": num("recovery_loss_pct"),
            "detected": detected if mode == "attack" else None,
            "detect_s": num("detect_time_s"),
            "isolated": detected if mode == "attack" else None,
            "isolate_s": (num("detect_time_s") or 0) + num("isolate_time_s")
            if num("isolate_time_s") is not None else None,
            "loss_at_detection_pct": None,
            "false_alarms": int(detected) if mode == "baseline" else 0,
            "directory": str(d / mode),
        })
    return rows


def collect(batch):
    rows = []
    for info in sorted(batch.glob("run_*/*/*/run_info.txt")):
        rows.append(setup_run(info.parent))
    for d in sorted(batch.glob("run_*/redirect")):
        rows.extend(redirect_runs(d, d.parent.name.removeprefix("run_")))
    df = pd.DataFrame(rows)
    if not df.empty:
        df["run"] = pd.to_numeric(df["run"], errors="coerce")
        for col in ("detected", "isolated"):
            df[col] = df[col].astype(
                "float")  # True/False -> 1/0, so the mean is a rate
    return df


def stats(df):
    groups = df.groupby(["topology", "test"], sort=False)
    out = groups.size().rename("runs").to_frame()
    for metric in METRICS:
        agg = groups[metric].agg(["mean", "std", "min", "max"])
        agg.columns = [f"{metric}_{c}" for c in agg.columns]
        out = out.join(agg)
    return out.reset_index()


def print_table(st):
    def fmt(mean, std, unit=""):
        if pd.isna(mean):
            return "-"
        return f"{mean:.1f}{unit}" + ("" if pd.isna(std) else f" ±{std:.1f}")

    header = ["topology", "test", "runs", "ping loss", "detected", "detect s",
              "isolated", "isolate s", "false alarms"]
    lines = [header]
    for _, r in st.iterrows():
        lines.append([
            r["topology"], r["test"], str(r["runs"]),
            fmt(r["ping_loss_pct_mean"], r["ping_loss_pct_std"], "%"),
            "-" if pd.isna(
                r["detected_mean"]) else f"{100 * r['detected_mean']:.0f}%",
            fmt(r["detect_s_mean"], r["detect_s_std"]),
            "-" if pd.isna(
                r["isolated_mean"]) else f"{100 * r['isolated_mean']:.0f}%",
            fmt(r["isolate_s_mean"], r["isolate_s_std"]),
            fmt(r["false_alarms_mean"], r["false_alarms_std"]),
        ])
    widths = [max(len(row[i]) for row in lines) for i in range(len(header))]
    for i, row in enumerate(lines):
        print("  ".join(cell.ljust(w) for cell, w in zip(row, widths)))
        if i == 0:
            print("  ".join("-" * w for w in widths))


def style(ax):
    ax.set_facecolor(SURFACE)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)
    ax.tick_params(colors=INK2, labelsize=8, length=0)
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def plot(df, path):
    # "redirect\nredirect_attack" -> "redirect\nattack", keeps the tick labels short
    names = [f"{t}\n{x.removeprefix(t + '_')}" for t, x in
             zip(df["topology"], df["test"])]
    labels = list(dict.fromkeys(names))
    df = df.assign(label=names)
    fig, axes = plt.subplots(2, 1, figsize=(max(6.5, 0.75 * len(labels)), 6.4),
                             facecolor=SURFACE, sharex=True)
    panels = ((axes[0], "ping_loss_pct", "Ping loss (%)", BLUE),
              (axes[1], "detect_s", "Detection after attack start (s)",
               ORANGE))
    rng = np.random.default_rng(0)
    for ax, metric, title, colour in panels:
        style(ax)
        for i, label in enumerate(labels):
            values = df.loc[df["label"] == label, metric].dropna().to_numpy()
            if len(values) == 0:
                continue
            jitter = rng.uniform(-0.12, 0.12, len(values))
            ax.scatter(i + jitter, values, s=18, color=colour, alpha=0.75,
                       zorder=3)
            ax.hlines(values.mean(), i - 0.28, i + 0.28, color=INK,
                      linewidth=1.6, zorder=4)
        ax.text(0.0, 1.03, title, transform=ax.transAxes, fontsize=9,
                color=INK,
                fontweight="bold", va="bottom")
    axes[1].set_xticks(range(len(labels)))
    axes[1].set_xticklabels(labels, fontsize=7, color=INK)
    fig.text(0.99, 0.01, "dots: individual runs, bar: mean", fontsize=7,
             color=INK2, ha="right")
    fig.tight_layout(h_pad=1.8)
    fig.savefig(path, dpi=200, facecolor=SURFACE)
    plt.close(fig)


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(1)
    batch = Path(sys.argv[1])
    df = collect(batch)
    if df.empty:
        print(f"No runs found in {batch}")
        sys.exit(1)
    out = batch / "comparison"
    out.mkdir(exist_ok=True)
    df.to_csv(out / "runs.csv", index=False)
    st = stats(df)
    st.to_csv(out / "stats.csv", index=False, float_format="%.3f")
    plot(df, out / "comparison.png")
    print_table(st)
    print(
        f"\nWritten {out / 'runs.csv'}, {out / 'stats.csv'} and {out / 'comparison.png'}")


if __name__ == "__main__":
    main()
