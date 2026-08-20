# WiFi Resilience & PMF Posture Analyzer

A passive 802.11 monitoring toolkit that detects deauthentication/disassociation
anomalies and evaluates whether a wireless network enforces **Protected
Management Frames (PMF / 802.11w)** and **WPA3-SAE**, the two mitigations that
defeat the classic deauth-flood denial-of-service attack.

This project is a **defensive / analysis** tool. It listens; it never
transmits. There is no code path anywhere in this repository capable of
injecting, spoofing, or sending 802.11 frames of any kind. See
[`docs/methodology.md`](docs/methodology.md) for the full threat model and
[`docs/lab-setup.md`](docs/lab-setup.md) for how to build a legal, isolated
test environment to run this against.

## Why this exists

Deauthentication attacks (broadcasting forged `802.11 Deauth`/`Disassoc`
frames) are one of the oldest and cheapest denial-of-service techniques
against WiFi. IEEE ratified **802.11w (PMF)** in 2009 and made it mandatory
for **WPA3** specifically to close this hole by cryptographically protecting
management frames. In practice, huge numbers of networks still run WPA2-only
with PMF disabled or merely "optional."

This tool answers two questions about a network you're authorized to test:

1. **Is it actually vulnerable?** (PMF/WPA3 posture scan of the beacon's RSN
   Information Element — no association required)
2. **Is it currently under a deauth-based DoS attempt?** (statistical
   anomaly detection over live captured management frames)

## Architecture

```
 ┌─────────────────┐     802.11 mgmt frames      ┌───────────────────┐
 │  Monitor-mode    │ ───────────────────────────▶│  frame_monitor.py  │
 │  WiFi adapter    │        (receive only)        │  (scapy sniff)     │
 └─────────────────┘                               └─────────┬──────────┘
                                                               │ structured
                                                               │ frame log
                                     ┌─────────────────────────┼─────────────────────────┐
                                     ▼                                                   ▼
                          ┌───────────────────┐                              ┌───────────────────┐
                          │ deauth_detector.py │                              │  pmf_scanner.py    │
                          │ burst/anomaly stats │                              │ RSN IE parser       │
                          └─────────┬───────────┘                              └─────────┬───────────┘
                                    │                                                     │
                                    └───────────────────┬─────────────────────────────────┘
                                                          ▼
                                                 ┌───────────────────┐
                                                 │    report.py       │
                                                 │ scored HTML report │
                                                 └───────────────────┘
```

## Features

- Passive 802.11 management-frame capture via `scapy` in monitor mode
- Deauth/disassoc flood detection using per-BSSID rate thresholding + z-score
  burst analysis (not just a naive counter)
- Reason-code distribution analysis (legitimate disconnects vs. forged floods
  often skew toward specific reason codes)
- RSN Information Element parsing to detect:
  - PMF capable (MFPC) / PMF required (MFPR) bits
  - AKM suite → WPA2-PSK vs WPA3-SAE vs transition mode
- Weighted resilience scoring (0–100) per BSSID with actionable remediation
- HTML report generation with charts

## Non-features (by design)

- ❌ No frame injection / transmission
- ❌ No deauthentication capability
- ❌ No handshake capture or cracking
- ❌ No association to networks you don't control

## Quick start

```bash
git clone https://github.com/yourname/wifi-resilience-analyzer.git
cd wifi-resilience-analyzer
pip install -r requirements.txt

# Put your adapter in monitor mode first (see docs/lab-setup.md)
sudo airmon-ng start wlan0

sudo python3 analyzer/frame_monitor.py --iface wlan0mon --duration 120 --out capture.json
python3 analyzer/pmf_scanner.py --in capture.json --out pmf_report.json
python3 analyzer/deauth_detector.py --in capture.json --out deauth_report.json
python3 analyzer/report.py --pmf pmf_report.json --deauth deauth_report.json --out report.html
```

## Sample output

| BSSID | SSID | WPA3-SAE | PMF | Deauth bursts (2m) | Resilience score |
|---|---|---|---|---|---|
| AA:BB:CC:11:22:33 | lab-wpa2-only | No | Disabled | 0 | 35/100 |
| AA:BB:CC:44:55:66 | lab-wpa3-pmf | Yes | Required | 0 | 96/100 |

Full report includes remediation text per finding, e.g.:

> **lab-wpa2-only**: PMF not advertised. This network's clients can be
> disconnected by anyone within radio range using forged deauth frames.
> Recommend enabling WPA3-SAE or, at minimum, "PMF: Required" on WPA2
> deployments that support 802.11w.

## Legal & Ethical Use

**Only run this against networks and clients you own or have explicit
written authorization to test.** Even though this tool is receive-only and
cannot attack anything, capturing 802.11 traffic from networks you don't
control may still violate wiretapping/interception law (e.g. U.S. Wiretap
Act, UK RIPA, or local equivalents) depending on jurisdiction. See
[`docs/lab-setup.md`](docs/lab-setup.md) for how to build an isolated lab.
This project is for education and authorized security assessment only.

## Built with

- [Scapy](https://scapy.net/) — 802.11 frame parsing
- Reference validation against the `aircrack-ng` suite (`airodump-ng`) output
  format — this project does not depend on or wrap aircrack-ng, it's an
  independent implementation used to cross-check results
- Python 3.11, Kali Linux

## License

MIT — see [LICENSE](LICENSE)
