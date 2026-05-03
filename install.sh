#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
#  RedMarauder — Install Script
#  Supported: ArchLinux | KaliLinux (Debian-based)
#  github.com/NuRichter/RedMarauder
# ══════════════════════════════════════════════════════════════════

set -e

RED='\033[0;31m'
GRN='\033[0;32m'
YLW='\033[0;33m'
CYN='\033[0;36m'
RST='\033[0m'

info()  { echo -e "${CYN}[*]${RST} $1"; }
ok()    { echo -e "${GRN}[+]${RST} $1"; }
warn()  { echo -e "${YLW}[!]${RST} $1"; }
err()   { echo -e "${RED}[-]${RST} $1"; }
die()   { err "$1"; exit 1; }

# ── Banner ────────────────────────────────────────────────────────
echo -e "${RED}"
cat << 'EOF'
██████╗ ███████╗██████╗ ███╗   ███╗ █████╗ ██████╗  █████╗ ██╗   ██╗██████╗ ███████╗██████╗
██╔══██╗██╔════╝██╔══██╗████╗ ████║██╔══██╗██╔══██╗██╔══██╗██║   ██║██╔══██╗██╔════╝██╔══██╗
██████╔╝█████╗  ██║  ██║██╔████╔██║███████║██████╔╝███████║██║   ██║██║  ██║█████╗  ██████╔╝
██╔══██╗██╔══╝  ██║  ██║██║╚██╔╝██║██╔══██║██╔══██╗██╔══██║██║   ██║██║  ██║██╔══╝  ██╔══██╗
██║  ██║███████╗██████╔╝██║ ╚═╝ ██║██║  ██║██║  ██║██║  ██║╚██████╔╝██████╔╝███████╗██║  ██║
╚═╝  ╚═╝╚══════╝╚═════╝ ╚═╝     ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚══════╝╚═╝  ╚═╝
EOF
echo -e "${RST}"
echo -e "${CYN}  Installation Script — github.com/NuRichter/RedMarauder${RST}"
echo ""

# ── Distro Detection ──────────────────────────────────────────────
if [ ! -f /etc/os-release ]; then
    die "Cannot detect OS."
fi

source /etc/os-release
DISTRO="${ID,,}"

case "$DISTRO" in
    arch|manjaro|endeavouros|artix)
        DISTRO_TYPE="arch"
        ok "Detected: Arch-based ($NAME)"
        ;;
    kali|debian|ubuntu|parrot)
        DISTRO_TYPE="debian"
        ok "Detected: Debian-based ($NAME)"
        ;;
    *)
        die "Unsupported distro: $NAME. Only ArchLinux and KaliLinux are supported."
        ;;
esac

# ── Root Check ────────────────────────────────────────────────────
if [ "$EUID" -ne 0 ]; then
    warn "Not running as root. Some installs may fail."
    warn "Re-run with: sudo bash install.sh"
fi

# ── Python Check ─────────────────────────────────────────────────
info "Checking Python 3.8+..."
if ! command -v python3 &>/dev/null; then
    die "Python3 not found."
fi

PY_VER=$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
PY_MAJ=$(echo "$PY_VER" | cut -d. -f1)
PY_MIN=$(echo "$PY_VER" | cut -d. -f2)

if [ "$PY_MAJ" -lt 3 ] || { [ "$PY_MAJ" -eq 3 ] && [ "$PY_MIN" -lt 8 ]; }; then
    die "Python 3.8+ required (found $PY_VER)"
fi
ok "Python $PY_VER OK"

# ── System Dependencies ───────────────────────────────────────────
info "Installing system dependencies..."

if [ "$DISTRO_TYPE" = "arch" ]; then
    pacman -Sy --noconfirm \
        python \
        python-pip \
        nmap \
        wireshark-cli \
        wireshark-qt \
        tshark \
        tcpdump \
        iw \
        net-tools \
        openssl \
        jdk-openjdk \
        libusb \
        usbutils 2>/dev/null || warn "Some packages failed (may already be installed)"

    # Add user to wireshark group
    if id -nG "$SUDO_USER" | grep -qw wireshark; then
        ok "User already in wireshark group."
    else
        groupadd -f wireshark
        usermod -aG wireshark "${SUDO_USER:-$USER}"
        ok "Added ${SUDO_USER:-$USER} to wireshark group."
    fi

    # Add user to uucp group (serial port access on Arch)
    usermod -aG uucp "${SUDO_USER:-$USER}"
    ok "Added ${SUDO_USER:-$USER} to uucp group (serial access)."

elif [ "$DISTRO_TYPE" = "debian" ]; then
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y \
        python3 \
        python3-pip \
        python3-venv \
        nmap \
        tshark \
        wireshark \
        tcpdump \
        iw \
        net-tools \
        openssl \
        default-jdk \
        libusb-1.0-0 \
        usbutils \
        curl 2>/dev/null || warn "Some packages failed (may already be installed)"

    # Configure tshark for non-root
    echo "wireshark-common wireshark-common/install-setuid boolean true" | debconf-set-selections
    dpkg-reconfigure -f noninteractive wireshark-common 2>/dev/null || true

    if id -nG "$SUDO_USER" | grep -qw wireshark; then
        ok "User already in wireshark group."
    else
        usermod -aG wireshark "${SUDO_USER:-$USER}"
        ok "Added ${SUDO_USER:-$USER} to wireshark group."
    fi

    # dialout group for serial on Kali/Debian
    usermod -aG dialout "${SUDO_USER:-$USER}"
    ok "Added ${SUDO_USER:-$USER} to dialout group (serial access)."
fi

ok "System dependencies installed."

# ── Virtual Environment ───────────────────────────────────────────
info "Setting up Python virtual environment..."
VENV_DIR="$(dirname "$0")/.venv"

python3 -m venv "$VENV_DIR"
source "$VENV_DIR/bin/activate"
pip install --upgrade pip -q

ok "Virtual environment: $VENV_DIR"

# ── Python Dependencies ───────────────────────────────────────────
info "Installing Python packages..."
pip install -r "$(dirname "$0")/requirements.txt" -q
ok "Python packages installed."

# ── Serial Port udev Rules ────────────────────────────────────────
info "Setting up udev rules for ESP32..."
cat > /etc/udev/rules.d/99-esp32.rules << 'UDEV'
# ESP32 / CH340 / CP210x USB-Serial adapters
SUBSYSTEM=="tty", ATTRS{idVendor}=="1a86", ATTRS{idProduct}=="7523", MODE="0666", GROUP="uucp", SYMLINK+="esp32"
SUBSYSTEM=="tty", ATTRS{idVendor}=="10c4", ATTRS{idProduct}=="ea60", MODE="0666", GROUP="uucp", SYMLINK+="esp32"
SUBSYSTEM=="tty", ATTRS{idVendor}=="0403", ATTRS{idProduct}=="6001", MODE="0666", GROUP="uucp"
SUBSYSTEM=="tty", ATTRS{idVendor}=="0403", ATTRS{idProduct}=="6010", MODE="0666", GROUP="uucp"
UDEV

udevadm control --reload-rules 2>/dev/null || true
udevadm trigger 2>/dev/null || true
ok "udev rules configured."

# ── Log Directories ────────────────────────────────────────────────
info "Creating directory structure..."
mkdir -p \
    "$(dirname "$0")/logs/nmap" \
    "$(dirname "$0")/logs/marauder" \
    "$(dirname "$0")/logs/burpsuite" \
    "$(dirname "$0")/captures"
ok "Directories created."

# ── Launch Script ─────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
LAUNCHER="/usr/local/bin/redmarauder"

cat > "$LAUNCHER" << EOF
#!/usr/bin/env bash
source "${SCRIPT_DIR}/.venv/bin/activate"
cd "${SCRIPT_DIR}"
exec python3 redmarauder.py "\$@"
EOF

chmod +x "$LAUNCHER"
ok "Launcher installed: /usr/local/bin/redmarauder"

# ── Done ───────────────────────────────────────────────────────────
echo ""
echo -e "${GRN}══════════════════════════════════════════════════${RST}"
echo -e "${GRN}  RedMarauder installed successfully!${RST}"
echo -e "${GRN}══════════════════════════════════════════════════${RST}"
echo ""
echo -e "  Run:   ${CYN}sudo redmarauder${RST}"
echo -e "  Help:  ${CYN}redmarauder --help${RST}"
echo -e "  Ports: ${CYN}redmarauder --list-ports${RST}"
echo ""
warn "Log out and back in for group changes (wireshark, uucp/dialout) to take effect."
echo ""
