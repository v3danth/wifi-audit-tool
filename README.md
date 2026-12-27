# wifi-audit-tool

A small CLI for **authorized** Wi-Fi security auditing — handshake capture and
offline password testing with the aircrack-ng suite, built around a deliberate,
logged target-selection step so you stay inside your engagement scope.

> ## ⚠️ Authorization is mandatory
> Use this only against networks **you own** or are **explicitly, contractually
> authorized in writing to test**. Being physically on-site, inside a client's
> building, or simply in range of a network is **not** authorization. Owning a
> building does not mean owning every network broadcasting inside it (tenants,
> guests, neighbors). Capturing or cracking traffic on networks you are not
> authorized to test is illegal in most jurisdictions. You, the operator, are
> solely responsible for staying within scope.

## Hardware notes

| Adapter | Monitor mode | Injection | Role |
|---|---|---|---|
| Intel `iwlwifi` (e.g. AC-9260) | flaky | ❌ no | stay-online / reporting |
| RTL8821AU (TP-Link Archer T2U Plus) | ✅ | ✅ (with [morrownr/8821au](https://github.com/morrownr/8821au-20210708) DKMS driver) | capture + injection |

Use the injection-capable USB adapter for capture/deauth; keep the onboard card
in managed mode for connectivity.

## Install

```bash
sudo apt install aircrack-ng iw python3-phonenumbers
pip install -e .          # or run via: python3 -m wifi_audit.cli
```

## Usage

### One continuous flow (recommended)

`auto` runs the whole pipeline in one command — build the wordlist, enable
monitor mode, scan, let you pick in-scope targets, capture a handshake each, and
crack — then prints a summary of which keys were recovered. It needs root. With
no `--wordlist` and no source flags it defaults to every source (all list words
plus the full regional phone sweep):

```bash
sudo wifi-audit auto                                  # all defaults, uses the USB adapter
sudo wifi-audit auto --iface wlan0 --region US --start 4155550100 --count 100
```

Only the chosen adapter is taken off NetworkManager (via `nmcli`), so a second,
built-in Wi-Fi card keeps its connection during the audit; it is handed back on
exit. `--no-kill` leaves NetworkManager fully alone. Candidates are streamed
straight into `aircrack-ng` (words first, phone sweep last), so the list is never
written to disk and the phone sweep can run unbounded until a key is found.

The wordlist is built inline from the same flags the `wordlist` command takes
(`--defaults`, `--github-common`, `--region/--start/--count`, `--phone-prefix`,
`--digits`, `--ssid`, `--bssid`, ...). To use
a list you already have, pass `--wordlist wl.txt` instead and omit the build
flags. `--github-common` pulls a common-password list from SecLists on GitHub
(cached after the first download). Use `--dry-run` to log a selection without
capturing, and `--managed` for the text picker instead of the live TUI.

### Speed and capture options

- **Early-stop capture**: capture terminates the moment a usable handshake is
  seen (checked every few seconds), instead of waiting out the full `--seconds`
  window — typically a few seconds rather than 60.
- **Adaptive time budget**: with an associated client, the full window plus a
  targeted deauth; with *no* client, a broadcast deauth reaches no one, so it is
  dropped and the wait is shortened (use `--pmkid` for a real clientless attack).
- **Skips what it can't crack**: WPA3/SAE-only APs are skipped with a note — SAE
  has no offline handshake/PMKID attack and WPA3's mandatory PMF rejects deauth.
  WPA2/WPA3 *transition* APs are still attempted (they expose a WPA2 handshake).
- **Dead-adapter guard**: if the USB adapter vanishes mid-run (driver reset or
  power drop — `No such device`), the run stops with a clear message instead of
  hammering a gone interface.
- **Targeted deauth**: when an associated client is seen in the scan's station
  table, the deauth is aimed at that client (more reliable than broadcast).
- **`--hashcat`**: crack on the GPU with hashcat mode 22000 (via `hcxpcapngtool`)
  — far faster than CPU aircrack-ng. Falls back to aircrack-ng if the tools are
  missing. Needs `hashcat` + `hcxtools`.
- **`--pmkid`** (experimental): capture a clientless PMKID with `hcxdumptool`
  (no client, no deauth) and crack it with hashcat. Needs `hcxdumptool` +
  `hashcat` + `hcxtools`; driver support (incl. RTL8821AU) varies by version.

The live selector itself is a fixed-cadence render loop with non-blocking input
and a status spinner showing scan freshness, so it stays responsive.

### Step by step

**1. Build a wordlist** (e.g. phone-number candidates for your own audit):

```bash
wifi-audit wordlist --region US --start 4155550100 --count 100 -o wl.txt
wifi-audit wordlist --defaults --github-common -o wl.txt   # + common list from GitHub
```

**2. Scan** into a CSV with airodump-ng:

```bash
sudo airmon-ng start wlan0            # USB RTL8821AU -> wlan0mon
sudo airodump-ng -w scan --output-format csv wlan0mon
```

**3. Select in-scope targets and audit:**

```bash
wifi-audit pick scan-01.csv --iface wlan0mon --wordlist wl.txt --deauth 5
```

You pick target(s) from the list (`1,3`, a range, or `all` after reviewing it),
confirm an in-scope attestation (logged with a timestamp), and the tool captures
a handshake per target and runs `aircrack-ng`. Use `--dry-run` to log a selection
without capturing.

## What the client does with the results

The point is hardening: any network whose key falls to a phone-number or
dictionary wordlist needs a long, random passphrase (WPA2) or, better, WPA3-SAE,
plus Protected Management Frames (802.11w) to blunt deauth. Report what cracked
and how fast.
