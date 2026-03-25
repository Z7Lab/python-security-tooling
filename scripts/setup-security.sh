#!/bin/bash
# Python package security setup
# Installs vulnerability scanners, threat detection, and hardens pip config
#
# Usage: ./scripts/setup-security.sh
# (No arguments needed - configures your system globally)

set -e

# Ignore any arguments (common mistake - audit script takes directory, this doesn't)
if [ -n "$1" ]; then
    echo "ℹ️  Note: This script configures your system globally (no arguments needed)"
    echo ""
fi

echo "=========================================="
echo "🐍 Python Security Tooling Setup"
echo "=========================================="
echo ""

# Colors for output
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# --- Detect OS ---
case "$(uname -s)" in
    Linux*)   OS="linux" ;;
    Darwin*)  OS="macos" ;;
    MINGW*|MSYS*|CYGWIN*) OS="windows" ;;
    *)        OS="unknown" ;;
esac
echo -e "${BLUE}Detected OS: $OS${NC}"

# --- Detect Python ---
if command -v python3 &>/dev/null; then
    PYTHON="python3"
elif command -v python &>/dev/null; then
    PYTHON="python"
else
    echo "❌ Python not found. Please install Python 3.9+ first."
    exit 1
fi

PY_VERSION=$($PYTHON --version 2>&1 | grep -oP '\d+\.\d+')
echo -e "${BLUE}Python version: $PY_VERSION ($PYTHON)${NC}"

PY_MAJOR=$(echo "$PY_VERSION" | cut -d. -f1)
PY_MINOR=$(echo "$PY_VERSION" | cut -d. -f2)
if [ "$PY_MAJOR" -lt 3 ] || { [ "$PY_MAJOR" -eq 3 ] && [ "$PY_MINOR" -lt 9 ]; }; then
    echo "❌ Python 3.9+ is required. Found: $PY_VERSION"
    exit 1
fi

# --- Detect pip ---
if command -v pip3 &>/dev/null; then
    PIP="pip3"
elif command -v pip &>/dev/null; then
    PIP="pip"
elif $PYTHON -m pip --version &>/dev/null; then
    PIP="$PYTHON -m pip"
else
    echo "❌ pip not found. Please install pip first."
    exit 1
fi

PIP_VERSION=$($PIP --version 2>&1 | grep -oP '\d+\.\d+' | head -1)
echo -e "${BLUE}pip version: $PIP_VERSION${NC}"

# --- Detect shell config ---
if [ -n "${ZSH_VERSION:-}" ] || [[ "$SHELL" == *"zsh"* ]]; then
    SHELL_RC="$HOME/.zshrc"
elif [ -n "${BASH_VERSION:-}" ] || [[ "$SHELL" == *"bash"* ]]; then
    SHELL_RC="$HOME/.bashrc"
else
    SHELL_RC="$HOME/.profile"
fi
echo -e "${BLUE}Shell config: $SHELL_RC${NC}"
echo ""

# --- Backup pip config ---
if [ "$OS" = "macos" ]; then
    pip_conf="$HOME/Library/Application Support/pip/pip.conf"
elif [ "$OS" = "windows" ]; then
    pip_conf="$APPDATA/pip/pip.ini"
else
    pip_conf="$HOME/.config/pip/pip.conf"
fi

timestamp=$(date +%Y%m%d-%H%M%S)
if [ -f "$pip_conf" ]; then
    cp "$pip_conf" "${pip_conf}.backup.$timestamp"
    echo "   Backup created: ${pip_conf}.backup.$timestamp"
fi

echo ""
echo "=========================================="
echo "🔧 Installing Security Tools"
echo "=========================================="
echo ""

# --- [1/6] pip-audit ---
echo -e "${BLUE}[1/6] Installing pip-audit (vulnerability scanner)...${NC}"
echo "   pip-audit scans installed packages against the Python Advisory Database."
echo "   Backed by Google & Trail of Bits."

if command -v pip-audit &>/dev/null || $PYTHON -m pip_audit --help &>/dev/null 2>&1; then
    echo -e "${GREEN}✅ pip-audit is already installed${NC}"
    pip-audit --version 2>/dev/null || true
else
    echo "   Installing pip-audit..."
    $PIP install pip-audit --quiet
    echo -e "${GREEN}✅ pip-audit installed${NC}"
fi
echo ""

# --- [2/6] Harden pip configuration ---
echo -e "${BLUE}[2/6] Hardening pip configuration...${NC}"

pip_conf_dir=$(dirname "$pip_conf")
mkdir -p "$pip_conf_dir"

cat > "$pip_conf" << 'PIPCONF'
[global]
# --- Security Hardening ---

# Only install from PyPI (prevent dependency confusion attacks)
index-url = https://pypi.org/simple/

# Require HTTPS for all package downloads
trusted-host =

# Timeout for network operations
timeout = 30

[install]
# Warn about outdated pip
upgrade-strategy = only-if-needed

# Compile .py files to .pyc (catches syntax errors early)
compile = true
PIPCONF

echo -e "${GREEN}✅ Hardened pip config written to: $pip_conf${NC}"
echo "   • Locked to PyPI HTTPS index only"
echo "   • 30s network timeout"
echo "   • Compile-on-install enabled"
echo "   • Upgrade strategy: only-if-needed"
echo ""

# --- [3/6] safety (optional) ---
echo -e "${BLUE}[3/6] safety (optional — additional vulnerability database)${NC}"
echo "   safety uses PyUp's separate vulnerability DB. Defense-in-depth."
echo "   Free tier available; paid plans cover 3x more vulnerabilities."
echo ""
echo "Install safety? (y/N)"
read -r install_safety
if [[ "$install_safety" =~ ^[Yy] ]]; then
    if command -v safety &>/dev/null; then
        echo -e "${GREEN}✅ safety is already installed${NC}"
    else
        echo "   Installing safety..."
        $PIP install safety --quiet
        echo -e "${GREEN}✅ safety installed${NC}"
    fi
else
    echo "   Skipping safety"
fi
echo ""

# --- [4/6] bandit (optional) ---
echo -e "${BLUE}[4/6] bandit (optional — static code security analysis)${NC}"
echo "   bandit scans YOUR Python code for common security issues"
echo "   (hardcoded passwords, SQL injection, insecure functions, etc.)"
echo ""
echo "Install bandit? (y/N)"
read -r install_bandit
if [[ "$install_bandit" =~ ^[Yy] ]]; then
    if command -v bandit &>/dev/null; then
        echo -e "${GREEN}✅ bandit is already installed${NC}"
    else
        echo "   Installing bandit..."
        $PIP install bandit --quiet
        echo -e "${GREEN}✅ bandit installed${NC}"
    fi
else
    echo "   Skipping bandit"
fi
echo ""

# --- [5/6] bandit-glassworm plugin ---
echo -e "${BLUE}[5/6] bandit-glassworm (supply chain threat detection)${NC}"
echo "   Adds Glassworm-specific checks to bandit:"
echo "   B901 — Unicode variation selector obfuscation"
echo "   B902 — Suspicious eval()/exec() deobfuscation chains"
echo "   B903 — Blockchain wallet/RPC C2 indicators"
echo ""

if ! command -v bandit &>/dev/null && ! $PYTHON -m bandit --version &>/dev/null 2>&1; then
    echo "   Skipping: bandit not installed (required for glassworm checks)"
else
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    plugin_dir="$(cd "$SCRIPT_DIR/.." && pwd)/plugins/bandit-glassworm"

    if [ ! -d "$plugin_dir" ]; then
        echo -e "${YELLOW}⚠️  Plugin directory not found at: $plugin_dir${NC}"
    elif $PYTHON -c "import bandit_glassworm" &>/dev/null 2>&1; then
        echo -e "${GREEN}✅ bandit-glassworm is already installed${NC}"
    else
        echo "   Installing bandit-glassworm..."
        $PIP install "$plugin_dir" --quiet
        echo -e "${GREEN}✅ bandit-glassworm installed${NC}"
    fi
fi
echo ""

# --- [6/6] Shell aliases ---
echo -e "${BLUE}[6/6] Shell aliases${NC}"
echo ""

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
alias_block="
# --- Python Security Tooling ---
alias py-audit='${SCRIPT_DIR}/audit-all-projects.sh'
alias py-sec-check='pip-audit && echo \"\" && echo \"=== Running safety check ===\" && safety check 2>/dev/null || true'
"

echo "Add convenience aliases to $SHELL_RC? (y/N)"
read -r add_aliases
if [[ "$add_aliases" =~ ^[Yy] ]]; then
    if grep -q "Python Security Tooling" "$SHELL_RC" 2>/dev/null; then
        echo -e "${YELLOW}⚠️  Aliases already exist in $SHELL_RC (skipping)${NC}"
    else
        echo "$alias_block" >> "$SHELL_RC"
        echo -e "${GREEN}✅ Aliases added to $SHELL_RC${NC}"
        echo "   py-audit       → Scan all projects in a directory"
        echo "   py-sec-check   → Quick scan of current environment"
    fi
else
    echo "   Skipping alias setup"
fi
echo ""

# --- Create security template ---
template_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/templates"
mkdir -p "$template_dir"

cat > "$template_dir/pyproject-security.toml" << 'TOML'
# Security-hardened pyproject.toml template
# Copy relevant sections into your project's pyproject.toml

[tool.bandit]
exclude_dirs = ["tests", "test"]
severity = "medium"

[tool.pip-audit]
strict = true
format = "columns"

[tool.pytest.ini_options]
markers = [
    "security: marks tests as security tests",
]
TOML

echo -e "${GREEN}✅ Template created at: $template_dir/pyproject-security.toml${NC}"

# --- Summary ---
echo ""
echo "=========================================="
echo "✅ Setup Complete!"
echo "=========================================="
echo ""

echo "Installed tools:"
echo -e "  ${GREEN}✅${NC} pip-audit  — Vulnerability scanning (PyPA/Google)"

if command -v safety &>/dev/null; then
    echo -e "  ${GREEN}✅${NC} safety     — Additional vulnerability database"
else
    echo -e "  ${YELLOW}⏭${NC}  safety     — Skipped"
fi

if command -v bandit &>/dev/null; then
    echo -e "  ${GREEN}✅${NC} bandit     — Static code security analysis"
else
    echo -e "  ${YELLOW}⏭${NC}  bandit     — Skipped"
fi

if $PYTHON -c "import bandit_glassworm" &>/dev/null 2>&1; then
    echo -e "  ${GREEN}✅${NC} glassworm  — Glassworm threat detection (B901/B902/B903)"
else
    echo -e "  ${YELLOW}⏭${NC}  glassworm  — Skipped"
fi

echo ""
echo "Configuration:"
echo -e "  ${GREEN}✅${NC} pip hardened (HTTPS-only, timeouts, compile-on-install)"
echo ""
echo "Quick start:"
echo "  pip-audit                              # Scan current environment"
echo "  pip-audit -r requirements.txt          # Scan a requirements file"
echo "  pip-audit --fix                        # Auto-fix vulnerabilities"
echo "  ./scripts/audit-all-projects.sh ~/dev  # Scan all projects"
echo ""

if grep -q "Python Security Tooling" "$SHELL_RC" 2>/dev/null; then
    echo -e "${YELLOW}⚡ Restart your terminal or run:${NC}"
    echo "  source $SHELL_RC"
fi
