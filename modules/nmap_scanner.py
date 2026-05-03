"""
modules/nmap_scanner.py — Nmap integration for RedMarauder

Wraps python-nmap and direct nmap CLI for flexible scanning.
"""

import os
import subprocess
import json
import xml.etree.ElementTree as ET
from datetime import datetime
from typing import Optional

from .utils import log_info, log_ok, log_warn, log_err, timestamp, ensure_dir, cmd_exists

try:
    import nmap as nmap_lib
    NMAP_LIB = True
except ImportError:
    NMAP_LIB = False


class NmapScanner:
    """
    Full Nmap scanner integration.
    Falls back to direct CLI if python-nmap unavailable.
    """

    SCAN_MODES = {
        "quick":  ["-T4", "-F", "--open"],
        "full":   ["-p-", "-T4", "--open"],
        "osver":  ["-sV", "-O", "--version-intensity", "5"],
        "vuln":   ["--script", "vuln", "-sV"],
        "syn":    ["-sS", "-T4", "--open"],
        "udp":    ["-sU", "-F", "--open"],
    }

    def __init__(self, output_dir: str = "logs/nmap"):
        self.output_dir = output_dir
        ensure_dir(output_dir)

        if not cmd_exists("nmap"):
            log_err("nmap not found. Install: sudo pacman -S nmap  OR  sudo apt install nmap")
        else:
            result = subprocess.run(["nmap", "--version"], capture_output=True, text=True)
            ver = result.stdout.split("\n")[0] if result.stdout else "unknown"
            log_ok(f"Nmap ready: {ver}")

    # ── Public API ─────────────────────────────────────────────────────────

    def scan(self, target: str, mode: str = "quick"):
        """Run a predefined scan mode."""
        if mode not in self.SCAN_MODES:
            log_err(f"Unknown mode '{mode}'. Options: {list(self.SCAN_MODES)}")
            return

        flags = self.SCAN_MODES[mode]
        self._run_scan(target, flags, label=mode)

    def custom_scan(self, target: str, flags_str: str):
        """Run nmap with user-specified flags string."""
        flags = flags_str.split()
        self._run_scan(target, flags, label="custom")

    def vuln_scan(self, target: str):
        self._run_scan(target, ["--script", "vuln", "-sV"], label="vuln")

    def service_scan(self, target: str):
        self._run_scan(target, ["-sV", "--version-intensity", "7", "-p-"], label="service")

    def ping_sweep(self, network: str):
        """Fast ping sweep for host discovery."""
        self._run_scan(network, ["-sn"], label="ping_sweep")

    # ── Internal ───────────────────────────────────────────────────────────

    def _run_scan(self, target: str, flags: list, label: str = "scan"):
        ts      = timestamp()
        xml_out = os.path.join(self.output_dir, f"nmap_{label}_{ts}.xml")
        txt_out = os.path.join(self.output_dir, f"nmap_{label}_{ts}.txt")

        cmd = ["nmap"] + flags + ["-oX", xml_out, "-oN", txt_out, target]

        log_info(f"Nmap [{label}] → {target}")
        log_info(f"Command: {' '.join(cmd)}")
        print()

        try:
            proc = subprocess.run(cmd, text=True)
            if proc.returncode == 0:
                log_ok(f"Scan complete. Results saved:")
                log_ok(f"  XML : {xml_out}")
                log_ok(f"  TXT : {txt_out}")
                self._print_summary(xml_out)
            else:
                log_err(f"Nmap exited with code {proc.returncode}")
        except FileNotFoundError:
            log_err("nmap executable not found.")
        except KeyboardInterrupt:
            log_warn("Scan interrupted.")

    def _print_summary(self, xml_path: str):
        """Parse XML and print a quick host/port summary."""
        if not os.path.exists(xml_path):
            return
        try:
            tree = ET.parse(xml_path)
            root = tree.getroot()
            hosts = root.findall("host")

            if not hosts:
                log_warn("No hosts found.")
                return

            print(f"\n\033[96m{'─'*60}\033[0m")
            print(f"\033[96m  SCAN SUMMARY — {len(hosts)} host(s)\033[0m")
            print(f"\033[96m{'─'*60}\033[0m")

            for host in hosts:
                addr_el = host.find("address[@addrtype='ipv4']")
                addr    = addr_el.get("addr") if addr_el is not None else "unknown"

                status_el = host.find("status")
                state     = status_el.get("state") if status_el is not None else "unknown"

                color = "\033[92m" if state == "up" else "\033[91m"
                print(f"\n  {color}● {addr}  [{state}]\033[0m")

                # Hostname
                hn = host.find("hostnames/hostname")
                if hn is not None:
                    print(f"    Hostname : {hn.get('name')}")

                # OS guess
                os_el = host.find("os/osmatch")
                if os_el is not None:
                    print(f"    OS       : {os_el.get('name')} ({os_el.get('accuracy')}%)")

                # Open ports
                ports = host.findall("ports/port")
                open_ports = [
                    p for p in ports
                    if p.find("state") is not None and p.find("state").get("state") == "open"
                ]

                if open_ports:
                    print(f"    {'PORT':<10} {'PROTO':<8} {'SERVICE':<20} {'VERSION'}")
                    print(f"    {'─'*60}")
                    for p in open_ports:
                        portid  = p.get("portid", "?")
                        proto   = p.get("protocol", "?")
                        svc_el  = p.find("service")
                        svc     = svc_el.get("name", "") if svc_el is not None else ""
                        ver     = svc_el.get("version", "") if svc_el is not None else ""
                        prod    = svc_el.get("product", "") if svc_el is not None else ""
                        print(f"    \033[93m{portid:<10}\033[0m {proto:<8} {svc:<20} {prod} {ver}")
                else:
                    print("    No open ports found.")

            print(f"\n\033[96m{'─'*60}\033[0m\n")

        except ET.ParseError as e:
            log_warn(f"Could not parse XML summary: {e}")
