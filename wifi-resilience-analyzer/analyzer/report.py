#!/usr/bin/env python3
"""
report.py — Combines pmf_scanner.py and deauth_detector.py output into a
single scored HTML report per BSSID.

Usage:
    python3 report.py --pmf pmf_report.json --deauth deauth_report.json --out report.html
"""
import argparse
import json
from datetime import datetime

BASELINE_SCORES = {
    "WPA3-SAE, PMF required (strongest)": 90,
    "WPA2, PMF required (802.11w retrofit)": 70,
    "WPA2, PMF capable but optional (partial protection)": 45,
    "No PMF support — vulnerable to deauth/disassoc DoS": 20,
}

REMEDIATION = {
    "WPA3-SAE, PMF required (strongest)":
        "No action needed — this is the recommended configuration.",
    "WPA2, PMF required (802.11w retrofit)":
        "Good posture for WPA2. Consider migrating to WPA3-SAE when client "
        "devices support it for additional protections beyond PMF.",
    "WPA2, PMF capable but optional (partial protection)":
        "PMF is supported but not enforced, so non-PMF clients can still be "
        "deauthenticated. Set PMF to 'Required' if all your clients support it.",
    "No PMF support — vulnerable to deauth/disassoc DoS":
        "This network's clients can be disconnected by anyone in radio range "
        "using forged deauth frames. Enable WPA3-SAE, or at minimum turn on "
        "802.11w/PMF if your AP and clients support it.",
}


def score_bssid(pmf_info: dict, deauth_info: dict) -> int:
    score = BASELINE_SCORES.get(pmf_info.get("posture"), 20)

    if deauth_info:
        if deauth_info.get("flood_detected"):
            score -= 30
        # reason code 7 skew is a classic forgery signature
        rc_dist = deauth_info.get("reason_code_distribution", {})
        if rc_dist.get("7", 0) > 0.5:
            score -= 10

    return max(0, min(100, score))


def build_report(pmf_data: dict, deauth_data: dict) -> dict:
    combined = {}
    all_bssids = set(pmf_data.keys()) | set(deauth_data.keys())
    for bssid in all_bssids:
        pmf_info = pmf_data.get(bssid, {"posture": "Unknown (no beacon captured)", "ssid": None})
        deauth_info = deauth_data.get(bssid, {})
        score = score_bssid(pmf_info, deauth_info)
        combined[bssid] = {
            "ssid": pmf_info.get("ssid"),
            "posture": pmf_info.get("posture"),
            "wpa3_capable": pmf_info.get("wpa3_capable", False),
            "pmf_required": pmf_info.get("pmf_required", False),
            "flood_detected": deauth_info.get("flood_detected", False),
            "deauth_frame_count": deauth_info.get("total_deauth_disassoc_frames", 0),
            "score": score,
            "remediation": REMEDIATION.get(pmf_info.get("posture"),
                                             "Insufficient data — capture beacon frames for this BSSID."),
        }
    return combined


def render_html(combined: dict) -> str:
    rows = ""
    for bssid, info in sorted(combined.items(), key=lambda kv: kv[1]["score"]):
        color = "#c0392b" if info["score"] < 50 else ("#e67e22" if info["score"] < 75 else "#27ae60")
        flood_badge = "🚩 FLOOD" if info["flood_detected"] else "—"
        rows += f"""
        <tr>
          <td>{info['ssid'] or '(hidden)'}<br><code>{bssid}</code></td>
          <td>{'Yes' if info['wpa3_capable'] else 'No'}</td>
          <td>{'Required' if info['pmf_required'] else 'Not required'}</td>
          <td>{flood_badge}</td>
          <td style="color:{color}; font-weight:bold;">{info['score']}/100</td>
          <td>{info['remediation']}</td>
        </tr>"""

    return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8">
<title>WiFi Resilience Report</title>
<style>
  body {{ font-family: -apple-system, sans-serif; margin: 40px; background:#f7f7f9; }}
  h1 {{ color: #222; }}
  table {{ border-collapse: collapse; width: 100%; background: white; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }}
  th, td {{ border: 1px solid #ddd; padding: 12px; text-align: left; vertical-align: top; }}
  th {{ background: #2c3e50; color: white; }}
  code {{ font-size: 0.85em; color: #666; }}
  .meta {{ color: #777; margin-bottom: 20px; }}
</style>
</head><body>
<h1>WiFi Resilience &amp; PMF Posture Report</h1>
<p class="meta">Generated {datetime.now().isoformat(timespec='seconds')} — lab-only, passive capture</p>
<table>
  <tr><th>Network</th><th>WPA3-SAE</th><th>PMF</th><th>Deauth activity</th><th>Score</th><th>Recommendation</th></tr>
  {rows}
</table>
</body></html>"""


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--pmf", required=True)
    ap.add_argument("--deauth", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    with open(args.pmf) as f:
        pmf_data = json.load(f)
    with open(args.deauth) as f:
        deauth_data = json.load(f)

    combined = build_report(pmf_data, deauth_data)

    with open(args.out, "w") as f:
        f.write(render_html(combined))

    print(f"[*] Wrote report for {len(combined)} networks -> {args.out}")


if __name__ == "__main__":
    main()
