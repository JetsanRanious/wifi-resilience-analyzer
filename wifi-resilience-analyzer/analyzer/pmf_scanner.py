#!/usr/bin/env python3
"""
pmf_scanner.py — Parses RSN Information Elements from captured beacons to
determine PMF (802.11w) and WPA3-SAE posture. Pure parsing, no radio I/O.

Usage:
    python3 pmf_scanner.py --in capture.json --out pmf_report.json
"""
import argparse
import json

# AKM (Authentication and Key Management) suite OUI+type, IEEE 802.11 RSN IE
AKM_SUITES = {
    "000fac02": "PSK (WPA2-Personal)",
    "000fac06": "PSK-SHA256",
    "000fac08": "SAE (WPA3-Personal)",
    "000fac09": "FT-SAE",
    "000fac12": "SAE-SHA384",
}

# RSN Capabilities field bit positions (little-endian 2 bytes after cipher/AKM lists)
MFPR_BIT = 1 << 6  # Management Frame Protection Required
MFPC_BIT = 1 << 7  # Management Frame Protection Capable


def parse_rsn_ie(rsn_hex: str) -> dict:
    """
    Parses a raw RSN IE (hex string, as captured from Dot11Elt.info) and
    returns AKM suites present and PMF capability/requirement flags.
    Format reference: IEEE 802.11-2020 Section 9.4.2.24.
    """
    try:
        data = bytes.fromhex(rsn_hex)
    except Exception:
        return {"error": "unparseable RSN IE"}

    result = {"akm_suites": [], "mfpc": False, "mfpr": False, "wpa3_capable": False}
    if len(data) < 8:
        return result

    idx = 2  # skip version (2 bytes)
    idx += 4  # skip group cipher suite (4 bytes)

    if idx + 2 > len(data):
        return result
    pairwise_count = int.from_bytes(data[idx:idx+2], "little")
    idx += 2
    idx += pairwise_count * 4  # skip pairwise cipher suites

    if idx + 2 > len(data):
        return result
    akm_count = int.from_bytes(data[idx:idx+2], "little")
    idx += 2

    for _ in range(akm_count):
        if idx + 4 > len(data):
            break
        suite_hex = data[idx:idx+4].hex()
        akm_name = AKM_SUITES.get(suite_hex, f"Unknown AKM ({suite_hex})")
        result["akm_suites"].append(akm_name)
        if "SAE" in akm_name:
            result["wpa3_capable"] = True
        idx += 4

    # RSN capabilities field (2 bytes) — where MFPC/MFPR live
    if idx + 2 <= len(data):
        rsn_cap = int.from_bytes(data[idx:idx+2], "little")
        result["mfpc"] = bool(rsn_cap & MFPC_BIT)
        result["mfpr"] = bool(rsn_cap & MFPR_BIT)

    return result


def classify_posture(parsed: dict) -> str:
    if parsed.get("wpa3_capable") and parsed.get("mfpr"):
        return "WPA3-SAE, PMF required (strongest)"
    if parsed.get("mfpr"):
        return "WPA2, PMF required (802.11w retrofit)"
    if parsed.get("mfpc"):
        return "WPA2, PMF capable but optional (partial protection)"
    return "No PMF support — vulnerable to deauth/disassoc DoS"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--in", dest="infile", required=True)
    ap.add_argument("--out", dest="outfile", required=True)
    args = ap.parse_args()

    with open(args.infile) as f:
        data = json.load(f)

    beacons_by_bssid = {}
    for frame in data.get("frames", []):
        if frame["subtype"] != "beacon" or not frame.get("rsn_ie_hex"):
            continue
        beacons_by_bssid[frame["bssid"]] = frame  # last-seen wins

    report = {}
    for bssid, frame in beacons_by_bssid.items():
        parsed = parse_rsn_ie(frame["rsn_ie_hex"])
        report[bssid] = {
            "ssid": frame.get("ssid"),
            "akm_suites": parsed.get("akm_suites", []),
            "wpa3_capable": parsed.get("wpa3_capable", False),
            "pmf_capable": parsed.get("mfpc", False),
            "pmf_required": parsed.get("mfpr", False),
            "posture": classify_posture(parsed),
        }

    with open(args.outfile, "w") as f:
        json.dump(report, f, indent=2)

    print(f"[*] Parsed PMF/WPA3 posture for {len(report)} networks -> {args.outfile}")
    for bssid, info in report.items():
        print(f"    {info['ssid']!r:30} {bssid}  {info['posture']}")


if __name__ == "__main__":
    main()
