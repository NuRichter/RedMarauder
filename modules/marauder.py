"""
modules/marauder.py — ESP32Marauder serial device interface

Communicates with the ESP32Marauder over UART/USB serial.
Supports all Marauder CLI commands and real-time output streaming.
"""

import time
import threading
import queue
from typing import Optional, List

try:
    import serial
    import serial.tools.list_ports
    SERIAL_OK = True
except ImportError:
    SERIAL_OK = False

from .utils import log_info, log_ok, log_warn, log_err, timestamp, ensure_dir

# Default serial settings for ESP32Marauder
DEFAULT_BAUD    = 115200
DEFAULT_TIMEOUT = 2        # seconds
OUTPUT_DIR      = "logs/marauder"


class MarauderDevice:
    """
    Interface to the ESP32Marauder device over serial.

    Marauder serial protocol:
      - Commands are sent as newline-terminated strings
      - Output is line-by-line ASCII
      - BAUD: 115200 (default)
    """

    # All known Marauder commands
    COMMANDS = {
        # Scanning
        "scanap":       "Scan for WiFi Access Points",
        "scansta":      "Scan for WiFi Stations",
        "stopscan":     "Stop current scan",
        # Sniffing
        "sniffbeacon":  "Sniff 802.11 Beacon frames",
        "sniffdeauth":  "Sniff Deauthentication frames",
        "sniffpmkid":   "Sniff PMKID from handshakes",
        "sniffpwn":     "Sniff Pairwise MIC Code",
        "sniffesp":     "Sniff raw ESP packets",
        # Attacks
        "deauth":       "Deauthentication attack",
        "beaconspam":   "Beacon frame spam",
        "probespam":    "Probe request spam",
        # Listing
        "list ap":      "List scanned Access Points",
        "list sta":     "List scanned Stations",
        "list ssid":    "List SSID list",
        # Misc
        "clearap":      "Clear AP list",
        "clearsta":     "Clear station list",
        "update":       "OTA update",
        "reboot":       "Reboot device",
        "help":         "Show help",
    }

    def __init__(self, port: str, baud: int = DEFAULT_BAUD):
        if not SERIAL_OK:
            raise ImportError("pyserial not installed. Run: pip install pyserial")

        self.port     = port
        self.baud     = baud
        self._serial: Optional[serial.Serial] = None
        self._rx_queue: queue.Queue = queue.Queue()
        self._rx_thread: Optional[threading.Thread] = None
        self._running = False
        self._scanned_aps: List[str] = []

        ensure_dir(OUTPUT_DIR)
        self._connect()

    # ── Connection ─────────────────────────────────────────────────────────

    def _connect(self):
        try:
            self._serial = serial.Serial(
                port=self.port,
                baudrate=self.baud,
                timeout=DEFAULT_TIMEOUT,
                bytesize=serial.EIGHTBITS,
                parity=serial.PARITY_NONE,
                stopbits=serial.STOPBITS_ONE,
            )
            time.sleep(1.5)  # let ESP32 settle after connect
            self._running = True
            self._start_rx_thread()
            log_ok(f"Marauder connected: {self.port} @ {self.baud} baud")
        except serial.SerialException as e:
            log_err(f"Failed to open serial port {self.port}: {e}")
            self._serial = None

    def reconnect(self, port: str, baud: int = DEFAULT_BAUD):
        self.disconnect()
        self.port = port
        self.baud = baud
        self._connect()

    def disconnect(self):
        self._running = False
        if self._rx_thread and self._rx_thread.is_alive():
            self._rx_thread.join(timeout=2)
        if self._serial and self._serial.is_open:
            self._serial.close()
        log_info("Marauder disconnected.")

    def is_connected(self) -> bool:
        return self._serial is not None and self._serial.is_open

    # ── RX Thread ──────────────────────────────────────────────────────────

    def _start_rx_thread(self):
        self._rx_thread = threading.Thread(
            target=self._rx_worker, daemon=True, name="marauder-rx"
        )
        self._rx_thread.start()

    def _rx_worker(self):
        while self._running and self.is_connected():
            try:
                line = self._serial.readline()
                if line:
                    decoded = line.decode("utf-8", errors="replace").rstrip()
                    self._rx_queue.put(decoded)
                    self._parse_ap_line(decoded)
            except serial.SerialException:
                break
            except Exception:
                continue

    def _parse_ap_line(self, line: str):
        """Try to extract AP info from scan output lines."""
        # Marauder AP output format: BSSID | RSSI | Channel | SSID
        if "|" in line and len(line.split("|")) >= 4:
            parts = [p.strip() for p in line.split("|")]
            if len(parts[0]) == 17:  # MAC format
                entry = f"{parts[0]}  CH:{parts[2]}  RSSI:{parts[1]}  SSID:{parts[3]}"
                if entry not in self._scanned_aps:
                    self._scanned_aps.append(entry)

    # ── Commands ───────────────────────────────────────────────────────────

    def send_command(self, cmd: str):
        if not self.is_connected():
            log_err("Not connected to Marauder device.")
            return
        try:
            payload = (cmd.strip() + "\r\n").encode("utf-8")
            self._serial.write(payload)
            self._serial.flush()
            log_info(f"→ Marauder: {cmd}")
        except serial.SerialException as e:
            log_err(f"Serial write error: {e}")

    def stream_output(self, timeout: int = 10, save: bool = True):
        """
        Read and print Marauder output for `timeout` seconds.
        Optionally save to log file.
        """
        log_lines = []
        deadline  = time.time() + timeout

        try:
            while time.time() < deadline:
                try:
                    line = self._rx_queue.get(timeout=0.3)
                    print(f"  \033[96m{line}\033[0m")
                    log_lines.append(line)
                except queue.Empty:
                    continue
        except KeyboardInterrupt:
            pass

        if save and log_lines:
            self._save_log(log_lines)

    def read_line(self, timeout: float = 2.0) -> Optional[str]:
        try:
            return self._rx_queue.get(timeout=timeout)
        except queue.Empty:
            return None

    def get_scanned_aps(self) -> List[str]:
        # Refresh list from device
        self.send_command("list ap")
        self.stream_output(timeout=3, save=False)
        return self._scanned_aps

    # ── Logging ────────────────────────────────────────────────────────────

    def _save_log(self, lines: List[str]):
        fname = f"{OUTPUT_DIR}/marauder_{timestamp()}.log"
        try:
            with open(fname, "w") as f:
                f.write("\n".join(lines))
            log_ok(f"Output saved: {fname}")
        except IOError as e:
            log_err(f"Failed to save log: {e}")

    # ── Convenience wrappers ───────────────────────────────────────────────

    def scan_aps(self, duration: int = 10):
        self.send_command("scanap")
        self.stream_output(timeout=duration)

    def scan_stations(self, duration: int = 10):
        self.send_command("scansta")
        self.stream_output(timeout=duration)

    def sniff_beacons(self, duration: int = 15):
        self.send_command("sniffbeacon")
        self.stream_output(timeout=duration)

    def sniff_deauth(self, duration: int = 15):
        self.send_command("sniffdeauth")
        self.stream_output(timeout=duration)

    def deauth_attack(self, bssid: str):
        self.send_command(f"deauth -b {bssid}")
        self.stream_output(timeout=5)

    def stop(self):
        self.send_command("stopscan")
        self.stream_output(timeout=2, save=False)
