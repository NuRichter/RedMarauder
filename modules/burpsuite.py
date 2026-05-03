"""
modules/burpsuite.py — BurpSuite proxy integration for RedMarauder

Manages BurpSuite process, system proxy settings, CA cert export,
and upstream proxy routing for Marauder-captured traffic.
"""

import os
import subprocess
import shutil
import socket
import requests
import time
from typing import Optional

from .utils import log_info, log_ok, log_warn, log_err, timestamp, ensure_dir, cmd_exists


class BurpSuiteProxy:
    """
    BurpSuite proxy integration.

    Supports:
      - Launching BurpSuite (Community/Pro JAR)
      - Setting/unsetting Linux system proxy via gsettings/env
      - Exporting and installing Burp CA cert
      - Routing Marauder traffic through Burp
      - Testing proxy connectivity
    """

    BURP_COMMUNITY_NAMES = [
        "burpsuite_community.jar",
        "burpsuite_community_linux.jar",
        "burpsuite",
    ]

    # Default Burp API port (Burp REST API, Pro only)
    BURP_API_PORT = 1337

    def __init__(self, host: str = "127.0.0.1", port: int = 8080, burp_jar: str = ""):
        self.host      = host
        self.port      = port
        self.burp_jar  = burp_jar
        self._process: Optional[subprocess.Popen] = None

        ensure_dir("logs/burpsuite")

        log_info(f"BurpSuite proxy configured: {host}:{port}")
        self._find_burp()

    # ── Burp Discovery ─────────────────────────────────────────────────────

    def _find_burp(self):
        """Auto-detect BurpSuite JAR or binary."""
        if self.burp_jar and os.path.exists(self.burp_jar):
            log_ok(f"BurpSuite JAR: {self.burp_jar}")
            return

        # Search common locations
        search_paths = [
            "/opt/BurpSuitePro/BurpSuitePro",
            "/opt/BurpSuiteCommunity/BurpSuiteCommunity",
            "/usr/bin/burpsuite",
            os.path.expanduser("~/BurpSuitePro/BurpSuitePro"),
            os.path.expanduser("~/burpsuite_community.jar"),
        ]
        for path in search_paths:
            if os.path.exists(path):
                self.burp_jar = path
                log_ok(f"Found BurpSuite: {path}")
                return

        # Check PATH
        for name in self.BURP_COMMUNITY_NAMES:
            found = shutil.which(name)
            if found:
                self.burp_jar = found
                log_ok(f"Found BurpSuite: {found}")
                return

        log_warn("BurpSuite not auto-detected. Set 'jar_path' in config.yaml.")

    # ── Launch ─────────────────────────────────────────────────────────────

    def start(self):
        """Start BurpSuite (headless or GUI)."""
        if not self.burp_jar:
            log_err("BurpSuite path unknown. Set jar_path in config.yaml.")
            return

        if self._process and self._process.poll() is None:
            log_warn("BurpSuite is already running.")
            return

        log_info(f"Starting BurpSuite: {self.burp_jar}")

        try:
            if self.burp_jar.endswith(".jar"):
                cmd = ["java", "-jar", self.burp_jar]
            else:
                cmd = [self.burp_jar]

            self._process = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            time.sleep(3)

            if self._process.poll() is None:
                log_ok(f"BurpSuite started (PID {self._process.pid}).")
                log_info(f"Proxy listener: {self.host}:{self.port}")
            else:
                log_err("BurpSuite exited immediately. Check your JAR path/Java version.")
        except FileNotFoundError:
            log_err("java not found. Install: sudo pacman -S jdk-openjdk  OR  sudo apt install default-jdk")

    def stop(self):
        if self._process:
            self._process.terminate()
            self._process.wait()
            log_ok("BurpSuite stopped.")
            self._process = None

    def launch_community(self):
        """Launch Burp Community Edition GUI (separate from start())."""
        for path in ["/usr/bin/burpsuite", shutil.which("burpsuite"), self.burp_jar]:
            if path and os.path.exists(path):
                subprocess.Popen([path])
                log_ok("Launched BurpSuite Community GUI.")
                return
        log_err("Cannot find BurpSuite Community. Install from https://portswigger.net/burp/communitydownload")

    # ── System Proxy ───────────────────────────────────────────────────────

    def set_system_proxy(self):
        """Set HTTP/HTTPS proxy system-wide (gsettings + env hints)."""
        proxy_url = f"http://{self.host}:{self.port}"
        log_info(f"Setting system proxy → {proxy_url}")

        # GNOME / most DE
        try:
            subprocess.run(["gsettings", "set", "org.gnome.system.proxy", "mode", "manual"], check=True)
            subprocess.run(["gsettings", "set", "org.gnome.system.proxy.http",  "host", self.host], check=True)
            subprocess.run(["gsettings", "set", "org.gnome.system.proxy.http",  "port", str(self.port)], check=True)
            subprocess.run(["gsettings", "set", "org.gnome.system.proxy.https", "host", self.host], check=True)
            subprocess.run(["gsettings", "set", "org.gnome.system.proxy.https", "port", str(self.port)], check=True)
            log_ok("GNOME proxy set.")
        except (FileNotFoundError, subprocess.CalledProcessError):
            pass

        # /etc/environment snippet
        env_snippet = (
            f"\n# RedMarauder BurpSuite Proxy\n"
            f"http_proxy={proxy_url}\n"
            f"https_proxy={proxy_url}\n"
            f"HTTP_PROXY={proxy_url}\n"
            f"HTTPS_PROXY={proxy_url}\n"
            f"no_proxy=localhost,127.0.0.1\n"
        )
        print(f"\n\033[93mAdd to your shell profile or /etc/environment:\033[0m")
        print(env_snippet)

        # Export for current process
        os.environ["http_proxy"]  = proxy_url
        os.environ["https_proxy"] = proxy_url
        os.environ["HTTP_PROXY"]  = proxy_url
        os.environ["HTTPS_PROXY"] = proxy_url
        log_ok("Environment proxy vars set for current session.")

    def unset_system_proxy(self):
        """Remove proxy settings."""
        try:
            subprocess.run(["gsettings", "set", "org.gnome.system.proxy", "mode", "none"])
        except FileNotFoundError:
            pass

        for var in ["http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"]:
            os.environ.pop(var, None)

        log_ok("Proxy settings cleared.")

    # ── CA Certificate ─────────────────────────────────────────────────────

    def export_ca_cert(self, out_path: str = "logs/burpsuite/burp_ca.der"):
        """
        Fetch Burp CA certificate from the proxy (Burp must be running).
        Burp serves it at http://<host>:<port>/cert
        """
        url = f"http://{self.host}:{self.port}/cert"
        log_info(f"Fetching Burp CA cert from {url}...")

        try:
            resp = requests.get(url, timeout=5)
            if resp.status_code == 200:
                with open(out_path, "wb") as f:
                    f.write(resp.content)
                log_ok(f"CA cert saved: {out_path}")
                log_info("Convert to PEM: openssl x509 -inform DER -in burp_ca.der -out burp_ca.pem")
            else:
                log_err(f"Unexpected status {resp.status_code}. Is BurpSuite running?")
        except requests.ConnectionError:
            log_err(f"Cannot reach {url}. Start BurpSuite proxy first.")

    def install_ca_to_system(self, cert_path: str = "logs/burpsuite/burp_ca.der"):
        """Install Burp CA cert into the OS trust store."""
        if not os.path.exists(cert_path):
            log_err(f"Cert not found: {cert_path}. Run 'Export CA cert' first.")
            return

        # Convert DER → PEM
        pem_path = cert_path.replace(".der", ".pem")
        subprocess.run(
            ["openssl", "x509", "-inform", "DER", "-in", cert_path, "-out", pem_path],
            check=True,
        )

        # Detect distro and install
        if os.path.exists("/etc/arch-release"):
            # Arch Linux
            dest = f"/etc/ca-certificates/trust-source/anchors/burp_ca.crt"
            shutil.copy(pem_path, dest)
            subprocess.run(["trust", "extract-compat"], check=True)
            log_ok(f"CA installed (Arch). Destination: {dest}")

        elif os.path.exists("/etc/debian_version"):
            # Kali / Debian
            dest = "/usr/local/share/ca-certificates/burp_ca.crt"
            shutil.copy(pem_path, dest)
            subprocess.run(["update-ca-certificates"], check=True)
            log_ok(f"CA installed (Kali). Destination: {dest}")

        else:
            log_warn("Unknown distro. Manually install cert.")
            print(f"  PEM cert: {pem_path}")

    # ── Upstream Proxy ─────────────────────────────────────────────────────

    def configure_upstream(self, upstream_host: str, upstream_port: int):
        """
        Print instructions to set Burp upstream proxy
        (routes intercepted traffic onward through another proxy).
        """
        log_info("Configure upstream proxy in BurpSuite:")
        print(f"""
  1. Open BurpSuite → Settings → Network → Connections
  2. Under "Upstream proxy servers", click Add
  3. Set:
       Destination host : *
       Proxy host       : {upstream_host}
       Proxy port       : {upstream_port}
  4. Click OK and Apply
        """)

    # ── Testing ────────────────────────────────────────────────────────────

    def test_proxy(self):
        """Test proxy connectivity by hitting a test URL through Burp."""
        proxy_url = f"http://{self.host}:{self.port}"
        test_url  = "http://httpbin.org/ip"

        log_info(f"Testing proxy {proxy_url} → {test_url}")

        # First check if port is open
        try:
            sock = socket.create_connection((self.host, self.port), timeout=3)
            sock.close()
            log_ok(f"Burp proxy port {self.port} is open.")
        except (ConnectionRefusedError, socket.timeout):
            log_err(f"Port {self.port} not reachable. Is BurpSuite running?")
            return

        # HTTP test
        try:
            resp = requests.get(
                test_url,
                proxies={"http": proxy_url, "https": proxy_url},
                timeout=10,
                verify=False,
            )
            log_ok(f"Proxy working! Response: {resp.json()}")
        except requests.RequestException as e:
            log_err(f"Proxy test failed: {e}")
