"""
modules/wireshark.py — Wireshark / tshark integration for RedMarauder

Provides live capture, PCAP saving, analysis, and GUI launch.
"""

import os
import subprocess
import time
import signal
from typing import Optional

from .utils import log_info, log_ok, log_warn, log_err, timestamp, ensure_dir, cmd_exists


class WiresharkCapture:
    """
    Wireshark/tshark wrapper for RedMarauder.

    tshark is used for CLI capture & analysis.
    Wireshark GUI is launched for interactive inspection.
    """

    def __init__(self, output_dir: str = "captures"):
        self.output_dir = output_dir
        ensure_dir(output_dir)

        self._check_tools()

    # ── Tool Checks ────────────────────────────────────────────────────────

    def _check_tools(self):
        ok_tshark = cmd_exists("tshark")
        ok_ws     = cmd_exists("wireshark")
        ok_tcpdump = cmd_exists("tcpdump")

        if ok_tshark:
            r = subprocess.run(["tshark", "--version"], capture_output=True, text=True)
            ver = r.stdout.split("\n")[0] if r.stdout else "unknown"
            log_ok(f"tshark ready: {ver}")
        else:
            log_warn("tshark not found. Install: sudo pacman -S wireshark-cli  OR  sudo apt install tshark")

        if ok_ws:
            log_ok("Wireshark GUI available.")
        else:
            log_warn("Wireshark GUI not found (optional). Install: wireshark")

        if ok_tcpdump:
            log_ok("tcpdump available as fallback.")

    # ── Interface Discovery ────────────────────────────────────────────────

    def list_interfaces(self):
        """List available capture interfaces."""
        if cmd_exists("tshark"):
            log_info("Available capture interfaces:")
            subprocess.run(["tshark", "-D"])
        elif cmd_exists("tcpdump"):
            subprocess.run(["tcpdump", "--list-interfaces"])
        else:
            log_err("Neither tshark nor tcpdump found.")

    # ── Live Capture ───────────────────────────────────────────────────────

    def live_capture(
        self,
        interface: str,
        bpf_filter: Optional[str] = None,
        display_filter: Optional[str] = None,
        count: Optional[int] = None,
    ):
        """
        Start a live tshark capture on `interface`.
        Streams packets to terminal. Ctrl+C to stop.
        """
        if not cmd_exists("tshark"):
            log_err("tshark required for live capture.")
            return

        cmd = ["tshark", "-i", interface, "-V", "-l"]

        if bpf_filter:
            cmd += ["-f", bpf_filter]
        if display_filter:
            cmd += ["-Y", display_filter]
        if count:
            cmd += ["-c", str(count)]

        log_info(f"Live capture on {interface} — Ctrl+C to stop")
        log_info(f"Command: {' '.join(cmd)}")
        print()

        try:
            proc = subprocess.Popen(cmd, text=True)
            proc.wait()
        except KeyboardInterrupt:
            proc.send_signal(signal.SIGINT)
            proc.wait()
            log_ok("Capture stopped.")
        except FileNotFoundError:
            log_err("tshark not found.")

    # ── Capture to PCAP ────────────────────────────────────────────────────

    def capture_to_file(
        self,
        interface: str,
        duration: int = 30,
        filename: str = "capture.pcap",
        bpf_filter: Optional[str] = None,
    ) -> Optional[str]:
        """
        Capture packets for `duration` seconds and save to PCAP.
        Returns the output file path.
        """
        if not (cmd_exists("tshark") or cmd_exists("tcpdump")):
            log_err("tshark or tcpdump required.")
            return None

        ts       = timestamp()
        base     = filename if filename.endswith(".pcap") else f"{filename}.pcap"
        out_path = os.path.join(self.output_dir, f"{ts}_{base}")

        if cmd_exists("tshark"):
            cmd = ["tshark", "-i", interface, "-a", f"duration:{duration}", "-w", out_path]
            if bpf_filter:
                cmd += ["-f", bpf_filter]
        else:
            # tcpdump fallback
            cmd = ["tcpdump", "-i", interface, "-G", str(duration), "-W", "1",
                   "-w", out_path]
            if bpf_filter:
                cmd += [bpf_filter]

        log_info(f"Capturing {duration}s on {interface} → {out_path}")

        try:
            proc = subprocess.Popen(cmd, text=True)
            # Show progress
            for remaining in range(duration, 0, -1):
                print(f"\r  \033[93m⏱  {remaining:>3}s remaining...\033[0m", end="", flush=True)
                time.sleep(1)
            print()
            proc.wait(timeout=5)
            log_ok(f"Capture saved: {out_path}")
            return out_path
        except KeyboardInterrupt:
            proc.send_signal(signal.SIGINT)
            proc.wait()
            log_ok(f"Capture stopped early. Saved: {out_path}")
            return out_path
        except Exception as e:
            log_err(f"Capture failed: {e}")
            return None

    # ── PCAP Analysis ──────────────────────────────────────────────────────

    def analyze_pcap(self, pcap_path: str, display_filter: str = ""):
        """
        Analyze a saved PCAP file with tshark.
        Applies an optional Wireshark display filter.
        """
        if not os.path.exists(pcap_path):
            log_err(f"File not found: {pcap_path}")
            return

        if not cmd_exists("tshark"):
            log_err("tshark required for PCAP analysis.")
            return

        cmd = ["tshark", "-r", pcap_path, "-V"]
        if display_filter:
            cmd += ["-Y", display_filter]

        log_info(f"Analyzing: {pcap_path}")
        if display_filter:
            log_info(f"Filter: {display_filter}")
        print()

        try:
            subprocess.run(cmd)
        except KeyboardInterrupt:
            log_warn("Analysis interrupted.")

    def pcap_stats(self, pcap_path: str):
        """Print protocol hierarchy stats of a PCAP."""
        if not os.path.exists(pcap_path):
            log_err(f"File not found: {pcap_path}")
            return
        log_info("Protocol hierarchy stats:")
        subprocess.run(["tshark", "-r", pcap_path, "-q", "-z", "io,phs"])

    def pcap_conversations(self, pcap_path: str, proto: str = "tcp"):
        """Print conversation list (tcp/udp/eth/ip)."""
        log_info(f"Conversations ({proto.upper()}):")
        subprocess.run(["tshark", "-r", pcap_path, "-q", "-z", f"conv,{proto}"])

    def extract_credentials(self, pcap_path: str):
        """Try to extract plaintext credentials from PCAP."""
        filters = {
            "HTTP Auth":  "http.authorization",
            "FTP creds":  "ftp.request.command == PASS",
            "POP3":       "pop.request.command == PASS",
            "IMAP":       "imap.request contains PASS",
            "Telnet":     "telnet",
        }
        for label, filt in filters.items():
            print(f"\n\033[93m─── {label} ───\033[0m")
            subprocess.run(
                ["tshark", "-r", pcap_path, "-Y", filt, "-T", "fields",
                 "-e", "ip.src", "-e", "ip.dst", "-e", "http.authorization"],
                text=True
            )

    # ── GUI ────────────────────────────────────────────────────────────────

    def open_gui(self, pcap_path: Optional[str] = None):
        """Open Wireshark GUI, optionally with a PCAP file."""
        if not cmd_exists("wireshark"):
            log_err("Wireshark GUI not installed.")
            return

        cmd = ["wireshark"]
        if pcap_path:
            if not os.path.exists(pcap_path):
                log_err(f"PCAP not found: {pcap_path}")
                return
            cmd.append(pcap_path)

        log_info("Launching Wireshark GUI...")
        subprocess.Popen(cmd)

    # ── Monitor Mode Helpers ───────────────────────────────────────────────

    @staticmethod
    def enable_monitor_mode(interface: str) -> bool:
        """Enable monitor mode on a WiFi interface (requires root)."""
        try:
            subprocess.run(["ip", "link", "set", interface, "down"],  check=True)
            subprocess.run(["iw",  "dev",  interface, "set",   "monitor", "none"], check=True)
            subprocess.run(["ip", "link", "set", interface, "up"],    check=True)
            log_ok(f"Monitor mode enabled: {interface}")
            return True
        except subprocess.CalledProcessError as e:
            log_err(f"Failed to enable monitor mode: {e}")
            return False

    @staticmethod
    def disable_monitor_mode(interface: str):
        """Restore managed mode."""
        try:
            subprocess.run(["ip", "link", "set", interface, "down"], check=True)
            subprocess.run(["iw",  "dev",  interface, "set",  "managed"],          check=True)
            subprocess.run(["ip", "link", "set", interface, "up"],   check=True)
            log_ok(f"Managed mode restored: {interface}")
        except subprocess.CalledProcessError as e:
            log_err(f"Failed to restore managed mode: {e}")
