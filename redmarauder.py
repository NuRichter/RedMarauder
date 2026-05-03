#!/usr/bin/env python3
"""
██████╗ ███████╗██████╗ ███╗   ███╗ █████╗ ██████╗  █████╗ ██╗   ██╗██████╗ ███████╗██████╗
██╔══██╗██╔════╝██╔══██╗████╗ ████║██╔══██╗██╔══██╗██╔══██╗██║   ██║██╔══██╗██╔════╝██╔══██╗
██████╔╝█████╗  ██║  ██║██╔████╔██║███████║██████╔╝███████║██║   ██║██║  ██║█████╗  ██████╔╝
██╔══██╗██╔══╝  ██║  ██║██║╚██╔╝██║██╔══██║██╔══██╗██╔══██║██║   ██║██║  ██║██╔══╝  ██╔══██╗
██║  ██║███████╗██████╔╝██║ ╚═╝ ██║██║  ██║██║  ██║██║  ██║╚██████╔╝██████╔╝███████╗██║  ██║
╚═╝  ╚═╝╚══════╝╚═════╝ ╚═╝     ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚══════╝╚═╝  ╚═╝
                 ESP32Marauder + Burpsuite + Nmap + Wireshark Integration
                        Only for: ArchLinux | KaliLinux
                        Author: NuRichter | github.com/NuRichter/RedMarauder
"""

import sys
import os
import argparse
import signal
import time

# ── Distro Guard ─────────────────────────────────────────────────────────────
def _check_distro():
    try:
        with open("/etc/os-release") as f:
            data = f.read().lower()
        if "arch" in data or "kali" in data or "manjaro" in data:
            return True
        print("\033[91m[!] RedMarauder only supports ArchLinux & KaliLinux.\033[0m")
        sys.exit(1)
    except FileNotFoundError:
        print("\033[91m[!] Cannot detect OS. Exiting.\033[0m")
        sys.exit(1)

_check_distro()

# ── Imports ───────────────────────────────────────────────────────────────────
from modules.marauder     import MarauderDevice
from modules.nmap_scanner import NmapScanner
from modules.wireshark    import WiresharkCapture
from modules.burpsuite    import BurpSuiteProxy
from modules.utils        import (
    banner, log_info, log_warn, log_err, log_ok,
    load_config, list_serial_ports, check_root
)

# ── Signal Handler ────────────────────────────────────────────────────────────
def _handle_sigint(sig, frame):
    print("\n\033[93m[!] Interrupted. Cleaning up...\033[0m")
    sys.exit(0)

signal.signal(signal.SIGINT, _handle_sigint)


# ═══════════════════════════════════════════════════════════════════════════════
# MENUS
# ═══════════════════════════════════════════════════════════════════════════════

def menu_marauder(device: MarauderDevice):
    """Interactive Marauder command menu."""
    commands = {
        "1":  ("Scan Access Points",          "scanap"),
        "2":  ("Scan Stations",               "scansta"),
        "3":  ("Sniff Beacon Frames",          "sniffbeacon"),
        "4":  ("Sniff Deauth Frames",          "sniffdeauth"),
        "5":  ("Sniff PMKID",                  "sniffpmkid"),
        "6":  ("Sniff Pairwise MIC Code",      "sniffpwn"),
        "7":  ("Sniff ESP Packets",            "sniffesp"),
        "8":  ("Deauth Attack (select AP)",    None),
        "9":  ("Beacon Spam",                  "beaconspam"),
        "10": ("Probe Spam",                   "probespam"),
        "11": ("Stop Current Scan",            "stopscan"),
        "12": ("List SSIDs",                   "list ap"),
        "13": ("List Stations",                "list sta"),
        "14": ("Send Raw Command",             None),
        "0":  ("Back",                         None),
    }

    while True:
        print("\n\033[96m╔══════════════════════════════╗")
        print("║    🛰  MARAUDER CONTROL       ║")
        print("╚══════════════════════════════╝\033[0m")
        for k, (label, _) in commands.items():
            print(f"  \033[93m[{k:>2}]\033[0m {label}")

        choice = input("\n\033[92mMarauder > \033[0m").strip()
        if choice == "0":
            break
        elif choice not in commands:
            log_warn("Invalid option.")
            continue

        label, cmd = commands[choice]

        if choice == "8":
            # Deauth — show scanned APs first
            aps = device.get_scanned_aps()
            if not aps:
                log_warn("No APs scanned. Run 'Scan Access Points' first.")
                continue
            for i, ap in enumerate(aps):
                print(f"  [{i}] {ap}")
            idx = input("Select AP index: ").strip()
            try:
                bssid = aps[int(idx)].split()[0]
                device.send_command(f"deauth -b {bssid}")
            except (IndexError, ValueError):
                log_err("Invalid selection.")
        elif choice == "14":
            raw = input("Enter raw command: ").strip()
            device.send_command(raw)
        else:
            device.send_command(cmd)

        # Stream output for 5 seconds
        log_info(f"Executing: {cmd} — streaming output (Ctrl+C to stop)...")
        device.stream_output(timeout=10)


def menu_nmap(nmap: NmapScanner):
    """Nmap scan menu."""
    print("\n\033[96m╔══════════════════════════════╗")
    print("║       🔍  NMAP SCANNER        ║")
    print("╚══════════════════════════════╝\033[0m")

    options = {
        "1": ("Quick Scan (-T4 -F)",               "quick"),
        "2": ("Full Port Scan (-p-)",               "full"),
        "3": ("OS + Version Detection (-sV -O)",    "osver"),
        "4": ("Vuln Script Scan (--script vuln)",   "vuln"),
        "5": ("SYN Stealth Scan (-sS)",             "syn"),
        "6": ("UDP Scan (-sU -F)",                  "udp"),
        "7": ("Custom Scan",                        "custom"),
        "0": ("Back",                               None),
    }

    for k, (label, _) in options.items():
        print(f"  \033[93m[{k}]\033[0m {label}")

    choice = input("\n\033[92mNmap > \033[0m").strip()
    if choice == "0":
        return

    target = input("Target (IP / CIDR / hostname): ").strip()
    if not target:
        log_warn("No target specified.")
        return

    if choice == "7":
        flags = input("Custom nmap flags: ").strip()
        nmap.custom_scan(target, flags)
    elif choice in options:
        _, mode = options[choice]
        nmap.scan(target, mode)
    else:
        log_warn("Invalid option.")


def menu_wireshark(ws: WiresharkCapture):
    """Wireshark/tshark menu."""
    print("\n\033[96m╔══════════════════════════════╗")
    print("║    🦈  WIRESHARK / TSHARK     ║")
    print("╚══════════════════════════════╝\033[0m")

    options = {
        "1": "List network interfaces",
        "2": "Start live capture (tshark)",
        "3": "Capture & save to PCAP",
        "4": "Open capture in Wireshark GUI",
        "5": "Analyze saved PCAP",
        "6": "Filter capture by display filter",
        "0": "Back",
    }

    for k, v in options.items():
        print(f"  \033[93m[{k}]\033[0m {v}")

    choice = input("\n\033[92mWireshark > \033[0m").strip()

    if choice == "0":
        return
    elif choice == "1":
        ws.list_interfaces()
    elif choice == "2":
        iface = input("Interface (e.g. wlan0): ").strip()
        filt  = input("BPF filter (or leave blank): ").strip()
        ws.live_capture(iface, bpf_filter=filt or None)
    elif choice == "3":
        iface    = input("Interface: ").strip()
        duration = input("Duration in seconds [30]: ").strip() or "30"
        fname    = input("Output filename [capture.pcap]: ").strip() or "capture.pcap"
        ws.capture_to_file(iface, int(duration), fname)
    elif choice == "4":
        pcap = input("PCAP file path: ").strip()
        ws.open_gui(pcap)
    elif choice == "5":
        pcap = input("PCAP file path: ").strip()
        filt = input("Display filter (e.g. http, dns, tcp): ").strip()
        ws.analyze_pcap(pcap, filt)
    elif choice == "6":
        iface = input("Interface: ").strip()
        filt  = input("Display filter: ").strip()
        ws.live_capture(iface, display_filter=filt)
    else:
        log_warn("Invalid option.")


def menu_burpsuite(burp: BurpSuiteProxy):
    """Burpsuite proxy menu."""
    print("\n\033[96m╔══════════════════════════════╗")
    print("║    🔥  BURPSUITE PROXY        ║")
    print("╚══════════════════════════════╝\033[0m")

    options = {
        "1": "Start BurpSuite",
        "2": "Set system proxy (127.0.0.1:8080)",
        "3": "Unset system proxy",
        "4": "Export Burp CA cert (for HTTPS interception)",
        "5": "Install Burp CA to system trust store",
        "6": "Configure upstream proxy for Marauder traffic",
        "7": "Test proxy connectivity",
        "8": "Launch BurpSuite Community (if installed)",
        "0": "Back",
    }

    for k, v in options.items():
        print(f"  \033[93m[{k}]\033[0m {v}")

    choice = input("\n\033[92mBurpSuite > \033[0m").strip()

    if choice == "0":
        return
    elif choice == "1":
        burp.start()
    elif choice == "2":
        burp.set_system_proxy()
    elif choice == "3":
        burp.unset_system_proxy()
    elif choice == "4":
        burp.export_ca_cert()
    elif choice == "5":
        burp.install_ca_to_system()
    elif choice == "6":
        host = input("Upstream proxy host [127.0.0.1]: ").strip() or "127.0.0.1"
        port = input("Upstream proxy port [8080]: ").strip() or "8080"
        burp.configure_upstream(host, int(port))
    elif choice == "7":
        burp.test_proxy()
    elif choice == "8":
        burp.launch_community()
    else:
        log_warn("Invalid option.")


# ═══════════════════════════════════════════════════════════════════════════════
# MAIN
# ═══════════════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description="RedMarauder — ESP32Marauder + Burpsuite + Nmap + Wireshark"
    )
    parser.add_argument("-p", "--port",    help="Serial port for ESP32 (e.g. /dev/ttyUSB0)")
    parser.add_argument("-b", "--baud",    default=115200, type=int, help="Baud rate [115200]")
    parser.add_argument("-c", "--config",  default="config/config.yaml", help="Config file path")
    parser.add_argument("--list-ports",    action="store_true", help="List available serial ports")
    parser.add_argument("--no-root-check", action="store_true", help="Skip root check")
    args = parser.parse_args()

    banner()

    if not args.no_root_check:
        check_root()

    cfg = load_config(args.config)

    if args.list_ports:
        list_serial_ports()
        sys.exit(0)

    # ── Serial Port Resolution ─────────────────────────────────────────────
    port = args.port or cfg.get("marauder", {}).get("port", "")
    baud = args.baud or cfg.get("marauder", {}).get("baud", 115200)

    if not port:
        log_warn("No serial port specified. Scanning...")
        ports = list_serial_ports(silent=True)
        if ports:
            port = ports[0]
            log_ok(f"Auto-selected: {port}")
        else:
            log_warn("No serial device found. Marauder features disabled.")

    # ── Init Modules ───────────────────────────────────────────────────────
    device = MarauderDevice(port, baud) if port else None
    nmap   = NmapScanner(output_dir=cfg.get("nmap", {}).get("output_dir", "logs/nmap"))
    ws     = WiresharkCapture(output_dir=cfg.get("wireshark", {}).get("output_dir", "captures"))
    burp   = BurpSuiteProxy(
        host=cfg.get("burpsuite", {}).get("host", "127.0.0.1"),
        port=cfg.get("burpsuite", {}).get("port", 8080),
        burp_jar=cfg.get("burpsuite", {}).get("jar_path", ""),
    )

    # ── Main Menu ──────────────────────────────────────────────────────────
    main_options = {
        "1": ("🛰  Marauder Control",  lambda: menu_marauder(device) if device else log_err("No Marauder device connected.")),
        "2": ("🔍  Nmap Scanner",      lambda: menu_nmap(nmap)),
        "3": ("🦈  Wireshark / tshark", lambda: menu_wireshark(ws)),
        "4": ("🔥  BurpSuite Proxy",   lambda: menu_burpsuite(burp)),
        "5": ("📋  List Serial Ports", list_serial_ports),
        "6": ("🔗  Connect Marauder",  lambda: _reconnect(device, cfg)),
        "0": ("❌  Exit",              None),
    }

    while True:
        print("\n\033[96m╔═══════════════════════════════════╗")
        print("║       RedMarauder  v1.0.0          ║")
        print("╚═══════════════════════════════════╝\033[0m")
        status = "\033[92m✔ Connected\033[0m" if (device and device.is_connected()) else "\033[91m✘ No Device\033[0m"
        print(f"  Device: {status}")
        print()
        for k, (label, _) in main_options.items():
            print(f"  \033[93m[{k}]\033[0m {label}")

        choice = input("\n\033[92mRedMarauder > \033[0m").strip()

        if choice == "0":
            log_info("Exiting RedMarauder. Stay safe.")
            if device:
                device.disconnect()
            break
        elif choice in main_options:
            _, action = main_options[choice]
            if action:
                action()
        else:
            log_warn("Invalid option.")


def _reconnect(device, cfg):
    ports = list_serial_ports(silent=True)
    if not ports:
        log_err("No serial devices found.")
        return
    for i, p in enumerate(ports):
        print(f"  [{i}] {p}")
    idx = input("Select port index: ").strip()
    try:
        port = ports[int(idx)]
        baud = cfg.get("marauder", {}).get("baud", 115200)
        device.reconnect(port, baud)
        log_ok(f"Connected to {port}")
    except Exception as e:
        log_err(f"Failed to connect: {e}")


if __name__ == "__main__":
    main()
