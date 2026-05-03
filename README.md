# RedMarauder

```
██████╗ ███████╗██████╗ ███╗   ███╗ █████╗ ██████╗  █████╗ ██╗   ██╗██████╗ ███████╗██████╗
██╔══██╗██╔════╝██╔══██╗████╗ ████║██╔══██╗██╔══██╗██╔══██╗██║   ██║██╔══██╗██╔════╝██╔══██╗
██████╔╝█████╗  ██║  ██║██╔████╔██║███████║██████╔╝███████║██║   ██║██║  ██║█████╗  ██████╔╝
██╔══██╗██╔══╝  ██║  ██║██║╚██╔╝██║██╔══██║██╔══██╗██╔══██║██║   ██║██║  ██║██╔══╝  ██╔══██╗
██║  ██║███████╗██████╔╝██║ ╚═╝ ██║██║  ██║██║  ██║██║  ██║╚██████╔╝██████╔╝███████╗██║  ██║
╚═╝  ╚═╝╚══════╝╚═════╝ ╚═╝     ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚══════╝╚═╝  ╚═╝
```

**ESP32Marauder + BurpSuite + Nmap + Wireshark Integration**

[![OS](https://img.shields.io/badge/OS-ArchLinux%20%7C%20KaliLinux-blue)](https://github.com/NuRichter/RedMarauder)
[![Python](https://img.shields.io/badge/Python-3.8%2B-green)](https://python.org)
[![License](https://img.shields.io/badge/License-MIT-red)](LICENSE)

---

## What is RedMarauder?

RedMarauder is a unified terminal-based security research framework that bridges the [ESP32Marauder](https://github.com/justcallmekoko/ESP32Marauder) WiFi/Bluetooth toolkit with three industry-standard tools:

| Tool | Role |
|------|------|
| **ESP32Marauder** | WiFi/BT scanning, sniffing, beacon/probe attacks |
| **Nmap** | Network discovery, port scanning, vuln scripts |
| **Wireshark / tshark** | Packet capture, live analysis, PCAP inspection |
| **BurpSuite** | HTTP/HTTPS proxy interception, CA cert management |

> **For: ArchLinux · KaliLinux only**

---

## Requirements

### Hardware
- ESP32 board with [Marauder firmware](https://github.com/justcallmekoko/ESP32Marauder/releases/latest) flashed
- USB cable (connected to `/dev/ttyUSB0` or `/dev/ttyACM0`)

### Software
- Python 3.8+
- nmap
- tshark / wireshark
- Java (for BurpSuite JAR)
- BurpSuite Community or Pro

---

## Installation

```bash
git clone https://github.com/NuRichter/RedMarauder.git
cd RedMarauder
sudo bash install.sh
```

The installer:
- Detects Arch vs Kali automatically
- Installs system packages (`nmap`, `tshark`, `wireshark`, `java`, etc.)
- Sets up udev rules for ESP32 USB-serial
- Adds your user to `wireshark` + `uucp`/`dialout` groups
- Creates Python virtualenv + installs pip deps
- Installs `/usr/local/bin/redmarauder` launcher

**Log out and back in** after install for group changes to apply.

---

## Usage

```bash
# Launch (root recommended for raw sockets / monitor mode)
sudo redmarauder

# Specify serial port explicitly
sudo redmarauder -p /dev/ttyUSB0

# List detected serial ports
redmarauder --list-ports

# Use custom config
redmarauder -c /path/to/config.yaml
```

### Main Menu

```
╔═══════════════════════════════════╗
║       RedMarauder  v1.0.0          ║
╚═══════════════════════════════════╝
  Device: ✔ Connected

  [ 1]  🛰  Marauder Control
  [ 2]  🔍  Nmap Scanner
  [ 3]  🦈  Wireshark / tshark
  [ 4]  🔥  BurpSuite Proxy
  [ 5]  📋  List Serial Ports
  [ 6]  🔗  Connect Marauder
  [ 0]  ❌  Exit
```

---

## Features

### 🛰 Marauder Control
Send any Marauder command directly from RedMarauder's menu. Output is streamed to terminal and saved to `logs/marauder/`.

| Command | Description |
|---------|-------------|
| `scanap` | Scan WiFi Access Points |
| `scansta` | Scan Stations (connected clients) |
| `sniffbeacon` | Capture 802.11 beacon frames |
| `sniffdeauth` | Detect deauthentication attacks |
| `sniffpmkid` | Capture PMKID for offline cracking |
| `deauth -b <BSSID>` | Deauth attack on target AP |
| `beaconspam` | Flood SSIDs |
| `list ap` | Show scanned APs |

### 🔍 Nmap Scanner
Full Nmap integration with XML output parsing and pretty-printed summaries.

- Quick scan (`-T4 -F`)
- Full port scan (`-p-`)
- OS + version detection (`-sV -O`)
- Vuln scripts (`--script vuln`)
- SYN stealth (`-sS`) — requires root
- UDP scan (`-sU`)
- Custom flags

Results saved to `logs/nmap/` as both XML and TXT.

### 🦈 Wireshark / tshark
- List network interfaces
- Live packet streaming in terminal
- Capture to PCAP file with countdown timer
- Open PCAP in Wireshark GUI
- Apply Wireshark display filters on live or saved captures
- Protocol hierarchy stats
- Conversation analysis
- Monitor mode enable/disable helper

Captures saved to `captures/`.

### 🔥 BurpSuite Proxy
- Auto-detect BurpSuite JAR or binary
- Start/stop BurpSuite process
- Set/unset system HTTP proxy (GNOME + env vars)
- Fetch Burp CA cert from proxy (`/cert` endpoint)
- Install CA into Arch / Kali trust store
- Configure upstream proxy
- Test proxy connectivity

---

## Configuration

Edit `config/config.yaml`:

```yaml
marauder:
  port: /dev/ttyUSB0    # Or leave empty for auto-detect
  baud: 115200

burpsuite:
  host: 127.0.0.1
  port: 8080
  jar_path: "/opt/BurpSuitePro/BurpSuitePro"

wireshark:
  default_interface: wlan0
  output_dir: captures

nmap:
  output_dir: logs/nmap
```

---

## Project Structure

```
RedMarauder/
├── redmarauder.py          ← Main entry point / interactive CLI
├── install.sh              ← Installer (Arch + Kali)
├── requirements.txt        ← Python dependencies
├── config/
│   └── config.yaml         ← User configuration
├── modules/
│   ├── __init__.py
│   ├── marauder.py         ← ESP32 serial interface
│   ├── nmap_scanner.py     ← Nmap wrapper
│   ├── wireshark.py        ← tshark / Wireshark wrapper
│   ├── burpsuite.py        ← BurpSuite proxy integration
│   └── utils.py            ← Logging, helpers, distro check
├── logs/
│   ├── marauder/           ← Marauder serial output logs
│   ├── nmap/               ← Nmap XML + TXT results
│   └── burpsuite/          ← Burp CA cert, misc logs
└── captures/               ← tshark / tcpdump PCAP files
```

---

## Based on

- [ESP32Marauder](https://github.com/justcallmekoko/ESP32Marauder) by justcallmekoko
- [Nmap](https://nmap.org)
- [Wireshark](https://wireshark.org)
- [BurpSuite](https://portswigger.net/burp)

---

## Legal Disclaimer

RedMarauder is intended **exclusively for authorized security research, penetration testing on networks you own or have explicit permission to test, and educational purposes.**

Unauthorized use against networks or systems you do not own is **illegal** and may result in criminal prosecution. The author accepts no responsibility for misuse.

---

## Author

**NuRichter** — [github.com/NuRichter](https://github.com/NuRichter)
