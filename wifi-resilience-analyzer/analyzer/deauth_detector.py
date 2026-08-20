#!/usr/bin/env python3
"""
deauth_detector.py — Statistical anomaly detection over a captured set of
deauth/disassoc frames. Pure analysis of already-captured data; contains
no capability to generate or send frames.

Detection approach:
  1. Bucket deauth/disassoc frames per BSSID into fixed time windows.
  2. Compute rate (frames/sec) per window.
  3. Flag windows whose rate exceeds mean + N*stddev (z-score) OR a hard
     floor threshold (protects against low-variance quiet captures where
     stddev is ~0).
  4. Separately score reason-code distribution: a heavy skew toward a
     single non-organic reason code (e.g. 7) across many distinct source
     MACs targeting one BSSID is a strong forgery signal.

Usage:
    python3 deauth_detector.py --in capture.json --out deauth_report.json
"""
import argparse
import json
import statistics
from collections import defaultdict

WINDOW_SECONDS = 5
Z_SCORE_THRESHOLD = 2.5
HARD_FLOOR_FRAMES_PER_WINDOW = 10  # e.g. 10 deauths in 5s = flood, regardless of stats


def bucket_frames(frames, window=WINDOW_SECONDS):
    """Returns {bssid: {window_start: count}}"""
    buckets = defaultdict(lambda: defaultdict(int))
    for f in frames:
        if f["subtype"] not in ("deauth", "disassoc"):
            continue
        bssid = f.get("bssid") or "unknown"
        w = int(f["ts"] // window) * window
        buckets[bssid][w] += 1
    return buckets


def reason_code_skew(frames, bssid):
    codes = [f["reason_code"] for f in frames
              if f.get("bssid") == bssid and f["subtype"] in ("deauth", "disassoc")
              and f.get("reason_code") is not None]
    if not codes:
        return {}
    total = len(codes)
    dist = defaultdict(int)
    for c in codes:
        dist[c] += 1
    return {str(k): round(v / total, 2) for k, v in dist.items()}


def analyze(data):
    frames = data.get("frames", [])
    buckets = bucket_frames(frames)

    report = {}
    for bssid, window_counts in buckets.items():
        counts = list(window_counts.values())
        mean = statistics.mean(counts) if counts else 0
        stdev = statistics.pstdev(counts) if len(counts) > 1 else 0

        flagged_windows = []
        for w, c in sorted(window_counts.items()):
            z = (c - mean) / stdev if stdev > 0 else 0
            is_flood = c >= HARD_FLOOR_FRAMES_PER_WINDOW or z >= Z_SCORE_THRESHOLD
            if is_flood:
                flagged_windows.append({"window_start": w, "count": c, "z_score": round(z, 2)})

        report[bssid] = {
            "total_deauth_disassoc_frames": sum(counts),
            "windows_analyzed": len(counts),
            "mean_per_window": round(mean, 2),
            "stdev_per_window": round(stdev, 2),
            "flagged_flood_windows": flagged_windows,
            "flood_detected": len(flagged_windows) > 0,
            "reason_code_distribution": reason_code_skew(frames, bssid),
        }

    return report


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--in", dest="infile", required=True)
    ap.add_argument("--out", dest="outfile", required=True)
    args = ap.parse_args()

    with open(args.infile) as f:
        data = json.load(f)

    report = analyze(data)

    with open(args.outfile, "w") as f:
        json.dump(report, f, indent=2)

    print(f"[*] Analyzed deauth/disassoc activity for {len(report)} BSSIDs -> {args.outfile}")
    for bssid, info in report.items():
        status = "FLOOD DETECTED" if info["flood_detected"] else "normal"
        print(f"    {bssid}  {info['total_deauth_disassoc_frames']} frames  [{status}]")


if __name__ == "__main__":
    main()
