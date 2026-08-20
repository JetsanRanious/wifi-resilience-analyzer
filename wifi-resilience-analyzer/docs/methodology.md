# Methodology & Threat Model

## Background: the deauthentication attack

802.11 management frames (beacons, probe requests/responses, association,
deauthentication, disassociation) were, prior to 802.11w, sent **entirely
unauthenticated and unencrypted**. Any device in radio range can forge a
`Deauthentication` frame claiming to be the AP (or the client) and the
receiving side has no way to verify it — it just disconnects.

This is the mechanism behind the classic "WiFi jammer" tools: they don't
jam radio at all, they simply spam forged deauth/disassoc frames faster than
clients can reconnect.

## The mitigation: 802.11w / Protected Management Frames (PMF)

Ratified in 2009, 802.11w adds a Message Integrity Check (via a group
management key negotiated during the 4-way handshake) to robust management
frames — including deauth and disassoc. A forged frame without the correct
MIC is silently dropped by a PMF-aware client.

Two relevant bits live in the **RSN Information Element** of a network's
beacon/probe response:

- **MFPC** (Management Frame Protection Capable) — the AP *supports* PMF
- **MFPR** (Management Frame Protection Required) — the AP *requires* PMF for
  all clients (no fallback to unprotected frames)

**WPA3-Personal (SAE)** makes PMF mandatory as part of the certification
requirement, which is why "just use WPA3" is the practical modern answer —
though many real deployments run in "WPA2/WPA3 transition mode," which
re-introduces weaknesses if not configured carefully (downgrade attacks).

## What this tool measures

| Signal | How it's captured | What it tells you |
|---|---|---|
| RSN IE MFPC/MFPR bits | Parsed from beacon frames, passively | Is PMF supported/required |
| AKM suite OUI | Parsed from RSN IE | PSK (WPA2) vs SAE (WPA3) vs both (transition mode) |
| Deauth/disassoc frame rate per BSSID | Live capture, sliding window | Is an attack likely in progress right now |
| Reason code distribution | Live capture | Forged floods often cluster on specific reason codes (e.g. 7 "Class 3 frame received from nonassociated station") vs. organic churn |

## Resilience scoring (0–100)

The score in `report.py` is a simple weighted heuristic, not a certified
metric — documented as such so it's defensible in an interview:

- WPA3-SAE with PMF required: baseline 90
- WPA2 with PMF required (802.11w retrofit): baseline 70
- WPA2 with PMF capable but optional: baseline 45
- WPA2, no PMF: baseline 20
- Minus points for observed deauth bursts during the capture window
- Plus/minus adjustments for reason-code anomaly score

## Validation approach

Findings are cross-checked against `airodump-ng`'s own PMF column output
(visible via `airodump-ng --wpa2` verbose mode / `wash` for WPS) on the same
lab APs, to confirm the independent RSN-IE parser in this project agrees
with the established tooling. This is documented in `docs/lab-setup.md`.

## Limitations (be upfront about these in an interview)

- Passive scanning cannot detect PMF enforcement that only manifests during
  the 4-way handshake's group key exchange — MFPC/MFPR bits are a strong
  signal but not 100% proof of runtime enforcement.
- Detection is statistical; a sufficiently low-rate deauth attack could stay
  under the anomaly threshold. This is a known limitation of rate-based IDS
  approaches generally, not unique to this tool.
- Requires a monitor-mode-capable adapter (e.g. chipsets supported by
  `aircrack-ng`'s driver patches).
