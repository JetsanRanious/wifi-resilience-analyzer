#!/usr/bin/env python3
"""
frame_monitor.py — Passive 802.11 management frame capture.

RECEIVE-ONLY. This module sniffs traffic via scapy and writes structured
JSON records. It contains no code path capable of transmitting, injecting,
or spoofing 802.11 frames. Requires a monitor-mode interface (see
docs/lab-setup.md) and root privileges to open the raw socket, exactly like
any packet sniffer (tcpdump, wireshark, airodump-ng).

Usage:
    sudo python3 frame_monitor.py --iface wlan0mon --duration 120 --out capture.json
"""
import argparse
import json
import time
from dataclasses import dataclass, asdict
from typing import Optional

try:
    from scapy.all import sniff
    from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Deauth, Dot11Disas, Dot11Elt
except ImportError:
    raise SystemExit(
        "scapy is required: pip install scapy\n"
        "Note: scapy's 802.11 layer needs an adapter in monitor mode to see anything."
    )

# 802.11 management frame subtypes we care about
SUBTYPE_BEACON = 8
SUBTYPE_DEAUTH = 12
SUBTYPE_DISASSOC = 10

REASON_CODE_MEANINGS = {
    1: "Unspecified reason",
    2: "Previous authentication no longer valid",
    3: "Deauthenticated because sending station is leaving",
    4: "Disassociated due to inactivity",
    6: "Class 2 frame received from nonauthenticated station",
    7: "Class 3 frame received from nonassociated station",
    8: "Disassociated because sending station is leaving BSS",
}


@dataclass
class FrameRecord:
    ts: float
    subtype: str          # "beacon" | "deauth" | "disassoc"
    bssid: Optional[str]
    src: Optional[str]
    dst: Optional[str]
    ssid: Optional[str] = None
    reason_code: Optional[int] = None
    reason_text: Optional[str] = None
    rsn_ie_hex: Optional[str] = None  # raw RSN IE bytes for pmf_scanner.py to parse


def parse_frame(pkt) -> Optional[FrameRecord]:
    if not pkt.haslayer(Dot11):
        return None
    dot11 = pkt[Dot11]

    # Only management frames (type == 0)
    if dot11.type != 0:
        return None

    ts = float(pkt.time)

    if dot11.subtype == SUBTYPE_BEACON and pkt.haslayer(Dot11Beacon):
        ssid = None
        rsn_hex = None
        elt = pkt.getlayer(Dot11Elt)
        while elt:
            if elt.ID == 0:  # SSID element
                try:
                    ssid = elt.info.decode(errors="replace")
                except Exception:
                    ssid = None
            elif elt.ID == 48:  # RSN Information Element
                rsn_hex = elt.info.hex()
            elt = elt.payload.getlayer(Dot11Elt)
        return FrameRecord(
            ts=ts, subtype="beacon", bssid=dot11.addr3,
            src=dot11.addr2, dst=dot11.addr1,
            ssid=ssid, rsn_ie_hex=rsn_hex,
        )

    if dot11.subtype == SUBTYPE_DEAUTH and pkt.haslayer(Dot11Deauth):
        reason = int(pkt[Dot11Deauth].reason)
        return FrameRecord(
            ts=ts, subtype="deauth", bssid=dot11.addr3,
            src=dot11.addr2, dst=dot11.addr1,
            reason_code=reason, reason_text=REASON_CODE_MEANINGS.get(reason, "Unknown"),
        )

    if dot11.subtype == SUBTYPE_DISASSOC and pkt.haslayer(Dot11Disas):
        reason = int(pkt[Dot11Disas].reason)
        return FrameRecord(
            ts=ts, subtype="disassoc", bssid=dot11.addr3,
            src=dot11.addr2, dst=dot11.addr1,
            reason_code=reason, reason_text=REASON_CODE_MEANINGS.get(reason, "Unknown"),
        )

    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--iface", required=True, help="monitor-mode interface, e.g. wlan0mon")
    ap.add_argument("--duration", type=int, default=60, help="capture duration in seconds")
    ap.add_argument("--out", required=True, help="output JSON file")
    args = ap.parse_args()

    records = []

    def handle(pkt):
        rec = parse_frame(pkt)
        if rec:
            records.append(asdict(rec))

    print(f"[*] Listening on {args.iface} for {args.duration}s (passive capture only)...")
    start = time.time()
    sniff(iface=args.iface, prn=handle, store=False, timeout=args.duration)
    elapsed = time.time() - start

    with open(args.out, "w") as f:
        json.dump({"captured_at": start, "duration_s": elapsed, "frames": records}, f, indent=2)

    print(f"[*] Captured {len(records)} management frames in {elapsed:.1f}s -> {args.out}")


if __name__ == "__main__":
    main()
