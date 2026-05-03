"""
modules/utils.py — RedMarauder utility helpers
"""

import os
import sys
import glob
import yaml
import time
import shutil
import subprocess
from datetime import datetime

# ── ANSI Colors ───────────────────────────────────────────────────────────────
R  = "\033[91m"   # red
G  = "\033[92m"   # green
Y  = "\033[93m"   # yellow
B  = "\033[94m"   # blue
C  = "\033[96m"   # cyan
W  = "\033[97m"   # white
RST = "\033[0m"


def log_info(msg):  print(f"{B}[*]{RST} {msg}")
def log_ok(msg):    print(f"{G}[+]{RST} {msg}")
def log_warn(msg):  print(f"{Y}[!]{RST} {msg}")
def log_err(msg):   print(f"{R}[-]{RST} {msg}")


def banner():
    art = f"""
{R}██████╗ ███████╗██████╗ {RST}{Y}███╗   ███╗ █████╗ ██████╗  █████╗ ██╗   ██╗██████╗ ███████╗██████╗{RST}
{R}██╔══██╗██╔════╝██╔══██╗{RST}{Y}████╗ ████║██╔══██╗██╔══██╗██╔══██╗██║   ██║██╔══██╗██╔════╝██╔══██╗{RST}
{R}██████╔╝█████╗  ██║  ██║{RST}{Y}██╔████╔██║███████║██████╔╝███████║██║   ██║██║  ██║█████╗  ██████╔╝{RST}
{R}██╔══██╗██╔══╝  ██║  ██║{RST}{Y}██║╚██╔╝██║██╔══██║██╔══██╗██╔══██║██║   ██║██║  ██║██╔══╝  ██╔══██╗{RST}
{R}██║  ██║███████╗██████╔╝{RST}{Y}██║ ╚═╝ ██║██║  ██║██║  ██║██║  ██║╚██████╔╝██████╔╝███████╗██║  ██║{RST}
{R}╚═╝  ╚═╝╚══════╝╚═════╝ {RST}{Y}╚═╝     ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚══════╝╚═╝  ╚═╝{RST}

{C}          ESP32Marauder + Burpsuite + Nmap + Wireshark Integration Framework{RST}
{W}          ArchLinux | KaliLinux          github.com/NuRichter/RedMarauder{RST}
"""
    print(art)


def check_root():
    if os.geteuid() != 0:
        log_warn("Some features (raw sockets, monitor mode) require root.")
        log_warn("Run with: sudo python3 redmarauder.py")


def load_config(path: str) -> dict:
    if not os.path.exists(path):
        log_warn(f"Config not found at {path}. Using defaults.")
        return {}
    with open(path) as f:
        return yaml.safe_load(f) or {}


def list_serial_ports(silent: bool = False) -> list:
    """List available serial ports (Linux only)."""
    patterns = [
        "/dev/ttyUSB*",
        "/dev/ttyACM*",
        "/dev/ttyS*",
        "/dev/serial/by-id/*",
    ]
    found = []
    for pat in patterns:
        found.extend(glob.glob(pat))

    found = sorted(set(found))

    if not silent:
        if found:
            log_ok(f"Found {len(found)} serial port(s):")
            for p in found:
                print(f"    {C}{p}{RST}")
        else:
            log_warn("No serial ports found.")

    return found


def timestamp() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def ensure_dir(path: str):
    os.makedirs(path, exist_ok=True)


def cmd_exists(name: str) -> bool:
    return shutil.which(name) is not None


def run_cmd(cmd: list, capture: bool = False, timeout: int = 60) -> subprocess.CompletedProcess:
    """Run a shell command, stream output or capture it."""
    try:
        if capture:
            return subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout
            )
        else:
            return subprocess.run(cmd, timeout=timeout)
    except subprocess.TimeoutExpired:
        log_err(f"Command timed out: {' '.join(cmd)}")
        raise
    except FileNotFoundError:
        log_err(f"Command not found: {cmd[0]}. Is it installed?")
        raise
