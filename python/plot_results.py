#!/usr/bin/env python3
"""
Builds the report graphs from the run folders in results/mesh and
results/linear for the packet-dropping attacks (greyhole, blackhole, random)
and the baseline.
Usage: python3 plot_results.py [results_dir]   (writes PNGs into <results_dir>/graphs/)
results_dir defaults to results/, and can be one repetition of run_all_tests.sh,
e.g. results/batch_<timestamp>/run_1
"""
import re
import sys
from datetime import datetime
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = (Path(sys.argv[1]).resolve() if len(sys.argv) > 1
        else Path(__file__).resolve().parent.parent / "results")
OUT = ROOT / "graphs"
TESTS = ["baseline", "greyhole", "blackhole", "random"]
TITLES = {"baseline": "Baseline (no attack)",
          "greyhole": "Greyhole (50% loss)",
          "blackhole": "Blackhole (100% loss)",
          "random": "Random (0-100% every 5 s)"}
BIN = 2.0  # seconds per delivery bin

# Reference palette, light mode
SURFACE, INK, INK2, GRID = "#fcfcfb", "#0b0b0b", "#52514e", "#e4e3df"
BLUE, ORANGE, BAND = "#2a78d6", "#eb6834", "#f0efec"
CRITICAL = "#d03b3b"


def run_dir(topology, test):
    return next((ROOT / topology).glob(f"*_{test}"))


def iso(ts):
    # attack.log uses ISO with offset, karaf uses "YYYY-MM-DDTHH:MM:SS,mmm" in UTC
    ts = ts.replace(",", ".")
    if "+" not in ts[10:]:
        ts += "+00:00"
    return datetime.fromisoformat(ts).timestamp()


def window(d):
    """Start and stop of the attack (or baseline) window, from attack.log"""
    start = stop = None
    for line in (d / "attack.log").read_text().splitlines():
        ts, event = line.split(" ", 2)[:2]
        if event in ("ATTACK_START", "BASELINE_START"):
            start = iso(ts)
        elif event in ("ATTACK_STOP", "BASELINE_STOP"):
            stop = iso(ts)
    return start, stop


def isolation(d):
    """Time of the first isolation and the measured loss that triggered it, or None"""
    loss = None
    for line in (d / "onos_monitor.log").read_text().splitlines():
        m = re.search(r"ANOMALY DROP .* loss=([\d.]+)%", line)
        if m and loss is None:
            loss = float(m.group(1))
        if "| Isolated " in line:
            return iso(line.split(" | ")[0]), loss
    return None, loss


def ping_outcomes(d):
    """Send time and delivered flag for every ping sequence number"""
    received, anchors_seq, anchors_t, max_seq = {}, [], [], 0
    interval = 0.2
    for line in (d / "ping.log").read_text().splitlines():
        m = re.match(r"\[([\d.]+)\] (.*)icmp_seq=(\d+)", line)
        if not m:
            continue
        t, text, seq = float(m.group(1)), m.group(2), int(m.group(3))
        max_seq = max(max_seq, seq)
        if "bytes from" in text:
            received[seq] = t
            anchors_seq.append(seq)
            anchors_t.append(t)
        elif text.startswith("no answer yet"):
            # printed when the next request is sent
            anchors_seq.append(seq)
            anchors_t.append(t - interval)
    order = np.argsort(anchors_seq)
    seqs = np.arange(1, max_seq + 1)
    sent = np.interp(seqs, np.array(anchors_seq)[order],
                     np.array(anchors_t)[order])
    ok = np.array([s in received for s in seqs])
    return sent, ok


def style(ax):
    ax.set_facecolor(SURFACE)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)
    ax.tick_params(colors=INK2, labelsize=8, length=0)
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def delivery_timeline():
    fig, axes = plt.subplots(len(TESTS), 1, figsize=(6.5, 7.2), sharex=True,
                             facecolor=SURFACE)
    for ax, test in zip(axes, TESTS):
        d = run_dir("linear", test)
        start, stop = window(d)
        iso_t, _ = isolation(d)
        sent, ok = ping_outcomes(d)
        rel = sent - start
        edges = np.arange(np.floor(rel.min() / BIN) * BIN, rel.max() + BIN,
                          BIN)
        idx = np.digitize(rel, edges)
        centres, pct = [], []
        for i in range(1, len(edges)):
            mask = idx == i
            if mask.sum():
                centres.append(edges[i - 1] + BIN / 2)
                pct.append(100.0 * ok[mask].mean())
        style(ax)
        ax.axvspan(0, stop - start, color=BAND, zorder=0)
        ax.plot(centres, pct, color=BLUE, linewidth=2, solid_joinstyle="round")
        ax.set_ylim(-5, 108)
        ax.set_yticks([0, 50, 100])
        ax.set_yticklabels(["0%", "50%", "100%"])
        ax.text(0.0, 1.04, TITLES[test], transform=ax.transAxes, fontsize=9,
                color=INK, fontweight="bold", va="bottom")
        if iso_t is not None:
            x = iso_t - start
            ax.axvline(x, color=CRITICAL, linewidth=1.2, linestyle=(0, (3, 2)))
            ax.text(x + 1, 50, f"s1 isolated (+{x:.1f} s)", fontsize=8,
                    color=INK,
                    va="center")
        if test == "baseline":
            ax.text((stop - start) / 2, 20, "attack window (none)", fontsize=8,
                    color=INK2, ha="center")
        else:
            ax.text((stop - start) / 2, 85 if iso_t is None else 20,
                    "attack window", fontsize=8, color=INK2, ha="center")
    axes[-1].set_xlabel("Seconds since attack start", fontsize=9, color=INK2)
    fig.text(0.01, 0.5, "Pings answered (2 s bins)", rotation=90, fontsize=9,
             color=INK2, va="center")
    fig.tight_layout(rect=(0.03, 0, 1, 1), h_pad=1.6)
    fig.savefig(OUT / "ping_delivery_linear.png", dpi=200, facecolor=SURFACE)
    plt.close(fig)


def ping_loss(d):
    m = re.search(r"([\d.]+)% packet loss", (d / "ping.log").read_text())
    return float(m.group(1))


def topology_comparison():
    mesh = [ping_loss(run_dir("mesh", t)) for t in TESTS]
    linear = [ping_loss(run_dir("linear", t)) for t in TESTS]
    x = np.arange(len(TESTS))
    w = 0.36
    fig, ax = plt.subplots(figsize=(6.5, 3.2), facecolor=SURFACE)
    style(ax)
    for offset, values, colour, name in ((-w / 2 - 0.01, mesh, BLUE, "Mesh"),
                                         (w / 2 + 0.01, linear, ORANGE,
                                          "Linear")):
        ax.bar(x + offset, values, w, color=colour, label=name)
        for xi, v in zip(x + offset, values):
            ax.text(xi, v + 2, f"{v:.0f}%", ha="center", fontsize=8, color=INK)
    ax.set_xticks(x)
    ax.set_xticklabels([TITLES[t].split(" (")[0] for t in TESTS], fontsize=9,
                       color=INK)
    ax.set_ylim(0, 100)
    ax.set_yticks([0, 25, 50, 75, 100])
    ax.set_yticklabels(["0%", "25%", "50%", "75%", "100%"])
    ax.set_ylabel("Ping loss h0 to h9 (whole run)", fontsize=9, color=INK2)
    leg = ax.legend(frameon=False, fontsize=9, loc="upper left")
    for text in leg.get_texts():
        text.set_color(INK)
    fig.tight_layout()
    fig.savefig(OUT / "ping_loss_mesh_vs_linear.png", dpi=200,
                facecolor=SURFACE)
    plt.close(fig)


def summary_table():
    print(
        "test, measured loss at detection, detection s, ping loss linear, ping loss mesh")
    for t in TESTS:
        d = run_dir("linear", t)
        start, _ = window(d)
        iso_t, loss = isolation(d)
        det = f"{iso_t - start:.1f}" if iso_t else "-"
        print(t, loss, det, ping_loss(d), ping_loss(run_dir("mesh", t)),
              sep=", ")


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    delivery_timeline()
    topology_comparison()
    summary_table()
