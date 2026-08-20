# Isolated Lab Setup

This tool must only be pointed at networks and devices you own or are
explicitly authorized in writing to test. Running 802.11 capture against
third-party networks can violate wiretap/interception statutes even though
this tool is receive-only. Build your own lab:

## Hardware

- A dedicated router/AP you own, factory-reset, not connected to your home
  production network or the internet if possible (or isolated on its own
  VLAN/SSID)
- A monitor-mode-capable USB WiFi adapter (common `aircrack-ng`-compatible
  chipsets: Atheros AR9271, Ralink RT3070, MediaTek MT7612U)
- 1–2 spare client devices (old phone, laptop, Raspberry Pi) to associate to
  your test AP and generate realistic traffic

## Configuration matrix to build

Set up your test AP with multiple SSIDs/profiles so you have known-good and
known-bad references to validate the scanner against:

| SSID | Security | PMF |
|---|---|---|
| `lab-wpa2-nopmf` | WPA2-PSK | Disabled |
| `lab-wpa2-pmf-optional` | WPA2-PSK | Capable, not required |
| `lab-wpa2-pmf-required` | WPA2-PSK | Required |
| `lab-wpa3-sae` | WPA3-SAE | Required (mandatory) |
| `lab-transition` | WPA2/WPA3 mixed | Capable |

Most consumer router firmware (OpenWrt, DD-WRT, or stock firmware on
recent hardware) exposes a PMF/802.11w dropdown per SSID.

## Putting your adapter in monitor mode

```bash
sudo airmon-ng check kill   # stop processes that interfere with monitor mode
sudo airmon-ng start wlan0  # creates wlan0mon
```

## Validating against airodump-ng

Before trusting this project's own RSN-IE parser, cross-check it:

```bash
sudo airodump-ng wlan0mon
```

`airodump-ng` shows an `ENC`/`CIPHER`/`AUTH` column; combine with
`wpa_supplicant -ie` dumps or `iw` scan output to confirm PMF bits, then
compare to this tool's `pmf_scanner.py` output for the same BSSID. Document
any discrepancy — that comparison is itself good interview material
("here's how I validated my parser against ground truth").

## Generating deauth events safely, for testing your *detector*

To test `deauth_detector.py`, you need *some* deauth frames in a capture to
detect. Two options that stay inside your own lab and don't require this
repo to contain injection code:

1. Use your AP's own admin panel to kick a client — many APs send a real
   disassociation frame when you do this from the web UI.
2. Use publicly available, already-existing lab tooling (e.g. the
   `aircrack-ng` suite's `aireplay-ng`, which ships with Kali) against your
   *own* lab AP/clients only, and feed the resulting `.pcap` into
   `frame_monitor.py`'s input format. This project intentionally does not
   reimplement that functionality — use the audited upstream tool for the
   attack side, and this repo for the analysis/detection side.

## Legal references to cite if asked in an interview

- Computer Fraud and Abuse Act (US) / Computer Misuse Act (UK) — unauthorized
  access statutes
- Wiretap Act (US) — interception of communications, relevant even for
  passive capture
- Your organization's authorized penetration testing / rules-of-engagement
  process, if used professionally
