#!/bin/bash
# Verify that Python security tooling is properly configured
# Run this anytime to confirm your protection is active
#
# Usage: ./scripts/verify-security.sh

# Colors
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

echo "=========================================="
echo "Security Verification Check"
echo "=========================================="
echo ""

pass_count=0
warn_count=0
fail_count=0

pass() {
    echo -e "  ${GREEN}PASS${NC}  $1"
    ((pass_count++))
}

warn() {
    echo -e "  ${YELLOW}WARN${NC}  $1"
    ((warn_count++))
}

fail() {
    echo -e "  ${RED}FAIL${NC}  $1"
    ((fail_count++))
}

skip() {
    echo -e "  ${BLUE}SKIP${NC}  $1"
}

echo -e "${BLUE}[1/5] pip-audit (Primary Vulnerability Scanner)${NC}"

pip_audit_installed=false

if command -v pip-audit &>/dev/null; then
    version=$(pip-audit --version 2>&1 | grep -oP '\d+\.\d+\.\d+' | head -1)
    if [ -z "$version" ]; then
        version=$(pip-audit --version 2>&1)
    fi
    pass "pip-audit installed ($version)"
    pip_audit_installed=true
elif python3 -m pip_audit --help &>/dev/null 2>&1; then
    version=$(python3 -m pip_audit --version 2>&1 | grep -oP '\d+\.\d+\.\d+' | head -1)
    pass "pip-audit installed via python3 -m ($version)"
    pip_audit_installed=true
else
    fail "pip-audit not installed -- run: ./scripts/setup-security.sh"
fi

if [ "$pip_audit_installed" = true ] && [ -n "$version" ]; then
    # Check minimum version (2.6.0+ supports pyproject.toml)
    major=$(echo "$version" | cut -d. -f1)
    minor=$(echo "$version" | cut -d. -f2)
    if [ -n "$major" ] && [ -n "$minor" ]; then
        if [ "$major" -ge 2 ] && [ "$minor" -ge 6 ] 2>/dev/null; then
            pass "pip-audit version current ($version)"
        else
            warn "pip-audit version outdated ($version) -- upgrade: pip install --upgrade pip-audit"
        fi
    fi
fi

echo ""

echo -e "${BLUE}[2/5] pip Configuration${NC}"

# Detect pip.conf path
if [[ "$(uname -s)" == Darwin* ]]; then
    pip_conf="$HOME/Library/Application Support/pip/pip.conf"
else
    pip_conf="$HOME/.config/pip/pip.conf"
fi

if [ -f "$pip_conf" ]; then
    pass "pip.conf exists ($pip_conf)"

    if grep -q "^index-url.*https://pypi.org/simple/" "$pip_conf" 2>/dev/null; then
        pass "pip: index-url locked to PyPI HTTPS"
    else
        fail "pip: index-url not set to https://pypi.org/simple/"
    fi

    # Check trusted-host is empty or absent
    trusted=$(grep "^trusted-host" "$pip_conf" 2>/dev/null | sed 's/trusted-host\s*=\s*//' | tr -d '[:space:]')
    if [ -z "$trusted" ]; then
        pass "pip: no trusted-host overrides (HTTPS enforced)"
    else
        warn "pip: trusted-host set to '$trusted' -- HTTPS verification bypassed"
    fi

    if grep -q "^timeout" "$pip_conf" 2>/dev/null; then
        pass "pip: timeout configured"
    else
        warn "pip: no timeout set"
    fi

    if grep -q "^compile.*=.*true" "$pip_conf" 2>/dev/null; then
        pass "pip: compile-on-install enabled"
    else
        warn "pip: compile-on-install not set"
    fi

    if grep -q "^upgrade-strategy.*=.*only-if-needed" "$pip_conf" 2>/dev/null; then
        pass "pip: upgrade-strategy = only-if-needed"
    else
        warn "pip: upgrade-strategy not set"
    fi

    if grep -q "^extra-index-url" "$pip_conf" 2>/dev/null; then
        extra_idx=$(grep "^extra-index-url" "$pip_conf" | sed 's/extra-index-url\s*=\s*//')
        warn "pip: extra-index-url found ($extra_idx) -- dependency confusion vector"
    else
        pass "pip: no extra-index-url (single index)"
    fi
else
    fail "pip.conf not found -- run: ./scripts/setup-security.sh"
fi

echo ""

echo -e "${BLUE}[3/5] Optional Security Tools${NC}"

safety_installed=false
bandit_installed=false

if command -v safety &>/dev/null; then
    safety_version=$(safety --version 2>&1 | grep -oP '\d+\.\d+\.\d+' | head -1)
    if [ -z "$safety_version" ]; then
        safety_version=$(safety --version 2>&1)
    fi
    pass "safety installed ($safety_version)"
    safety_installed=true
elif python3 -m safety --version &>/dev/null 2>&1; then
    safety_version=$(python3 -m safety --version 2>&1 | grep -oP '\d+\.\d+\.\d+' | head -1)
    pass "safety installed via python3 -m ($safety_version)"
    safety_installed=true
else
    skip "safety not installed (optional -- additional vuln database)"
fi

if command -v bandit &>/dev/null; then
    bandit_version=$(bandit --version 2>&1 | grep -oP '\d+\.\d+\.\d+' | head -1)
    if [ -z "$bandit_version" ]; then
        bandit_version=$(bandit --version 2>&1)
    fi
    pass "bandit installed ($bandit_version)"
    bandit_installed=true
elif python3 -m bandit --version &>/dev/null 2>&1; then
    bandit_version=$(python3 -m bandit --version 2>&1 | grep -oP '\d+\.\d+\.\d+' | head -1)
    pass "bandit installed via python3 -m ($bandit_version)"
    bandit_installed=true
else
    skip "bandit not installed (optional -- static code security analysis)"
fi

glassworm_installed=false

if python3 -c "import bandit_glassworm" &>/dev/null 2>&1; then
    gw_version=$(python3 -c "
import importlib.metadata
print(importlib.metadata.version('bandit-glassworm'))
" 2>/dev/null || echo "unknown")
    pass "bandit-glassworm installed ($gw_version) -- Glassworm threat detection (B901/B902/B903)"
    glassworm_installed=true
else
    if [ "$bandit_installed" = true ]; then
        warn "bandit-glassworm not installed -- run: pip install ./plugins/bandit-glassworm"
    else
        skip "bandit-glassworm not installed (requires bandit)"
    fi
fi

if command -v pip-compile &>/dev/null; then
    pass "pip-tools installed (pip-compile available for hash generation)"
elif python3 -m piptools --version &>/dev/null 2>&1; then
    pass "pip-tools installed via python3 -m"
else
    skip "pip-tools not installed (optional -- enables pip-compile --generate-hashes)"
fi

echo ""

echo -e "${BLUE}[4/5] Shell Integration${NC}"

# Check if shell rc files contain the security aliases
shell_sourced=false
for rc_file in ~/.bashrc ~/.zshrc ~/.bash_profile ~/.profile; do
    if [ -f "$rc_file" ] && grep -q "Python Security Tooling" "$rc_file" 2>/dev/null; then
        pass "Shell integration sourced in $(basename $rc_file)"
        shell_sourced=true

        # Check individual aliases
        if grep -q "alias py-audit=" "$rc_file" 2>/dev/null; then
            pass "py-audit alias configured"
        else
            warn "py-audit alias missing from $(basename $rc_file)"
        fi

        if grep -q "alias py-sec-check=" "$rc_file" 2>/dev/null; then
            pass "py-sec-check alias configured"
        else
            warn "py-sec-check alias missing from $(basename $rc_file)"
        fi

        break
    fi
done

if [ "$shell_sourced" = false ]; then
    fail "Shell integration not found in any rc file -- run: ./scripts/setup-security.sh"
fi

# Check that scripts are accessible
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -f "$script_dir/audit-all-projects.sh" ]; then
    pass "audit-all-projects.sh found"
else
    warn "audit-all-projects.sh not found at expected location"
fi

if [ -f "$script_dir/scan-source-threats.sh" ]; then
    pass "scan-source-threats.sh found"
else
    warn "scan-source-threats.sh not found at expected location"
fi

if [ -f "$script_dir/check-pypi-metadata.py" ]; then
    pass "check-pypi-metadata.py found (PyPI supply chain metadata checks)"
else
    warn "check-pypi-metadata.py not found at expected location"
fi

echo ""

echo -e "${BLUE}[5/5] Coverage Summary${NC}"
echo ""
echo "  pip-audit scans installed packages and requirements files for known CVE"
echo "  vulnerabilities using the Python Advisory Database (PyPA)."
echo ""

if [ "$safety_installed" = true ]; then
    safety_col="safety"
else
    safety_col="NOT COVERED"
fi

if [ "$bandit_installed" = true ]; then
    bandit_col="bandit"
else
    bandit_col="NOT COVERED"
fi

if [ "$glassworm_installed" = true ]; then
    glassworm_col="glassworm"
else
    glassworm_col="NOT COVERED"
fi

if [ "$pip_audit_installed" = true ]; then
    echo "    Threat                  | pip install     | requirements.txt | Your Code"
    echo "    ------------------------|-----------------|------------------|----------"
    echo "    Known CVEs (deps)       | pip-audit       | pip-audit        | N/A"
    echo "    Additional CVE coverage | $safety_col  | $safety_col   | N/A"
    echo "    Code security issues    | N/A             | N/A              | $bandit_col"
    echo "    Unicode obfuscation     | $glassworm_col  | N/A              | $glassworm_col"
    echo "    Eval/exec chains        | $glassworm_col  | N/A              | $glassworm_col"
    echo "    Blockchain C2           | $glassworm_col  | N/A              | $glassworm_col"
    echo "    Malicious setup.py      | --only-binary   | --only-binary    | N/A"
    echo "    Supply chain metadata   | check-pypi-meta | check-pypi-meta  | N/A"
else
    echo "    Threat                  | pip install     | requirements.txt | Your Code"
    echo "    ------------------------|-----------------|------------------|----------"
    echo "    Known CVEs (deps)       | NOT COVERED     | NOT COVERED      | N/A"
    echo "    Additional CVE coverage | $safety_col  | $safety_col   | N/A"
    echo "    Code security issues    | N/A             | N/A              | $bandit_col"
    echo "    Unicode obfuscation     | $glassworm_col  | N/A              | $glassworm_col"
    echo "    Eval/exec chains        | $glassworm_col  | N/A              | $glassworm_col"
    echo "    Blockchain C2           | $glassworm_col  | N/A              | $glassworm_col"
    echo "    Malicious setup.py      | --only-binary   | --only-binary    | N/A"
    echo "    Supply chain metadata   | check-pypi-meta | check-pypi-meta  | N/A"
    echo ""
    echo "  Install pip-audit to close the CVE gap:"
    echo "    ./scripts/setup-security.sh"
fi
echo ""

echo "=========================================="
echo "Summary"
echo "=========================================="
echo -e "  ${GREEN}PASS: $pass_count${NC}  ${YELLOW}WARN: $warn_count${NC}  ${RED}FAIL: $fail_count${NC}"
echo ""

if [ $fail_count -gt 0 ]; then
    echo -e "${RED}Some checks failed.${NC} Run ./scripts/setup-security.sh to fix."
    exit 1
elif [ $warn_count -gt 0 ]; then
    echo -e "${YELLOW}Some warnings detected.${NC} Review items above."
    exit 0
else
    echo -e "${GREEN}All checks passed.${NC}"
    exit 0
fi
