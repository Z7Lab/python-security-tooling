#!/bin/bash
# Automated Python security audit for all projects
# Run weekly or after package updates
#
# Usage:
#   ./scripts/audit-all-projects.sh              - Scans current directory
#   ./scripts/audit-all-projects.sh /path/to/dir - Scans specified directory

# Get the directory to scan
if [ -n "$1" ]; then
    SCAN_DIR="$(cd "$1" && pwd)"
    if [ ! -d "$SCAN_DIR" ]; then
        echo "Error: Directory '$1' does not exist"
        exit 1
    fi
else
    SCAN_DIR="$(pwd)"
fi

# Get the directory where this script is located (for log/script output)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TIMESTAMP=$(date +%Y-%m-%d_%H-%M-%S)
mkdir -p "$SCRIPT_DIR/logs" "$SCRIPT_DIR/fix-scripts"
LOG_FILE="$SCRIPT_DIR/logs/pip-audit-$TIMESTAMP.log"
FIX_SCRIPT="$SCRIPT_DIR/fix-scripts/fix-vulnerabilities-$TIMESTAMP.sh"

# Colors
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

echo "==================================================================" | tee -a "$LOG_FILE"
echo "Python Security Audit - $(date)" | tee -a "$LOG_FILE"
echo "==================================================================" | tee -a "$LOG_FILE"
echo "Scanning directory: $SCAN_DIR" | tee -a "$LOG_FILE"
echo "Log file: $LOG_FILE" | tee -a "$LOG_FILE"
echo "" | tee -a "$LOG_FILE"

# Pre-flight checks
if command -v pip-audit &> /dev/null; then
    echo "pip-audit: installed ($(pip-audit --version 2>&1 | head -1))" | tee -a "$LOG_FILE"
else
    echo "ERROR: pip-audit not installed. Run: ./scripts/setup-security.sh" | tee -a "$LOG_FILE"
    exit 1
fi

if command -v safety &> /dev/null; then
    echo "safety: installed" | tee -a "$LOG_FILE"
else
    echo "safety: not installed (optional — additional vuln database)" | tee -a "$LOG_FILE"
fi

if python3 -c "import bandit_glassworm" &>/dev/null 2>&1; then
    echo "bandit-glassworm: installed (B901/B902/B903 threat detection)" | tee -a "$LOG_FILE"
else
    echo "bandit-glassworm: not installed (run scan-source-threats.sh for threat detection)" | tee -a "$LOG_FILE"
fi
echo "" | tee -a "$LOG_FILE"
echo "NOTE: This audit scans installed project dependencies for known CVEs" | tee -a "$LOG_FILE"
echo "  using pip-audit. Source-level threats (malware patterns, .pth files," | tee -a "$LOG_FILE"
echo "  persistence backdoors) are scanned separately by scan-source-threats.sh." | tee -a "$LOG_FILE"
echo "" | tee -a "$LOG_FILE"

# Counters
total_projects=0
clean_projects=0
vulnerable_projects=0
skipped_projects=0
total_vulns=0

# Initialize fix script
echo "#!/bin/bash" > "$FIX_SCRIPT"
echo "# Auto-generated vulnerability fix script" >> "$FIX_SCRIPT"
echo "# Generated: $(date)" >> "$FIX_SCRIPT"
echo "# Based on audit log: $(basename "$LOG_FILE")" >> "$FIX_SCRIPT"
echo "" >> "$FIX_SCRIPT"
echo "# Usage:" >> "$FIX_SCRIPT"
echo "#   ./$(basename "$FIX_SCRIPT")           - Safe fixes only" >> "$FIX_SCRIPT"
echo "#   ./$(basename "$FIX_SCRIPT") --force   - Include breaking changes" >> "$FIX_SCRIPT"
echo "" >> "$FIX_SCRIPT"
echo 'FORCE="${1:-}"' >> "$FIX_SCRIPT"
echo 'if [ "$FORCE" = "--force" ]; then' >> "$FIX_SCRIPT"
echo '    echo "⚠️  Running with --force (may include breaking changes)"' >> "$FIX_SCRIPT"
echo '    echo ""' >> "$FIX_SCRIPT"
echo 'fi' >> "$FIX_SCRIPT"
echo "" >> "$FIX_SCRIPT"

# Track results for fix script summary
echo "FIXED=()" >> "$FIX_SCRIPT"
echo "FAILED=()" >> "$FIX_SCRIPT"
echo "" >> "$FIX_SCRIPT"

# Find Python projects
find_projects() {
    find "$1" -maxdepth 4 -type f \( \
        -name "requirements.txt" -o \
        -name "pyproject.toml" -o \
        -name "Pipfile.lock" -o \
        -name "poetry.lock" -o \
        -name "setup.py" -o \
        -name "setup.cfg" \
    \) 2>/dev/null | \
    while read -r f; do dirname "$f"; done | \
    sort -u | \
    grep -v '__pycache__' | \
    grep -v '.git/' | \
    grep -v 'node_modules/' | \
    grep -v '.tox/' | \
    grep -v '.venv/' | \
    grep -v 'venv/' | \
    grep -v '.eggs/' || true
}

# Check if project has hardened pyproject.toml
check_hardening() {
    local project_dir="$1"
    if [ -f "$project_dir/pyproject.toml" ]; then
        if grep -q "\[tool.pip-audit\]" "$project_dir/pyproject.toml" 2>/dev/null; then
            return 0
        fi
    fi
    return 1
}

# Audit a single project
audit_project() {
    local project_dir="$1"
    local project_name
    project_name=$(basename "$project_dir")

    total_projects=$((total_projects + 1))

    # Check hardening
    if ! check_hardening "$project_dir"; then
        echo -e "  ${YELLOW}⚠️  $project_name: no project-level hardening (pyproject.toml missing [tool.pip-audit])${NC}" | tee -a "$LOG_FILE"
    fi

    # Determine scan target
    local scan_args=()
    local scan_method=""

    if [ -f "$project_dir/requirements.txt" ]; then
        scan_method="requirements.txt"
        scan_args=("-r" "$project_dir/requirements.txt")
    elif [ -f "$project_dir/requirements/base.txt" ]; then
        scan_method="requirements/base.txt"
        scan_args=("-r" "$project_dir/requirements/base.txt")
    fi

    # Fallback to venv scan
    if [ ${#scan_args[@]} -eq 0 ]; then
        local site_pkg=""
        for v in "$project_dir/.venv" "$project_dir/venv" "$project_dir/env"; do
            if [ -d "$v" ]; then
                site_pkg=$(find "$v" -type d -name "site-packages" 2>/dev/null | head -1)
                break
            fi
        done

        if [ -n "$site_pkg" ]; then
            scan_method="virtualenv"
            scan_args=("--path" "$site_pkg")
        fi
    fi

    if [ ${#scan_args[@]} -eq 0 ]; then
        echo "  ⏭  $project_name: No scannable files found (skipped)" | tee -a "$LOG_FILE"
        skipped_projects=$((skipped_projects + 1))
        return
    fi

    # Run pip-audit
    local audit_output
    local audit_exit=0
    audit_output=$(pip-audit "${scan_args[@]}" --format columns 2>&1) || audit_exit=$?

    if [ $audit_exit -eq 0 ]; then
        echo -e "  ${GREEN}✅ $project_name: No vulnerabilities found (via $scan_method)${NC}" | tee -a "$LOG_FILE"
        clean_projects=$((clean_projects + 1))
    else
        local vuln_count
        vuln_count=$(echo "$audit_output" | grep -cE '(PYSEC|CVE|GHSA)-' || echo "0")
        total_vulns=$((total_vulns + vuln_count))

        echo -e "  ${RED}⚠️  $project_name: $vuln_count vulnerabilities found (via $scan_method)${NC}" | tee -a "$LOG_FILE"

        # Show details
        echo "$audit_output" | grep -E '(PYSEC|CVE|GHSA|Name|----)' | while read -r line; do
            echo "      $line" | tee -a "$LOG_FILE"
        done

        vulnerable_projects=$((vulnerable_projects + 1))

        # Add to fix script
        if [ -n "${scan_args[1]:-}" ] && [ -f "${scan_args[1]:-}" ]; then
            echo "" >> "$FIX_SCRIPT"
            echo "# --- Fix: $project_name ---" >> "$FIX_SCRIPT"
            echo "echo '📦 Fixing vulnerabilities in $project_name...'" >> "$FIX_SCRIPT"
            echo "if pip-audit ${scan_args[*]} --fix 2>&1; then" >> "$FIX_SCRIPT"
            echo "    FIXED+=(\"$project_name\")" >> "$FIX_SCRIPT"
            echo "else" >> "$FIX_SCRIPT"
            echo "    echo '⚠️  Some fixes may require manual intervention'" >> "$FIX_SCRIPT"
            echo "    FAILED+=(\"$project_name\")" >> "$FIX_SCRIPT"
            echo "fi" >> "$FIX_SCRIPT"
        fi
    fi

    # Also run safety if available
    if command -v safety &>/dev/null && [ -f "$project_dir/requirements.txt" ]; then
        local safety_output
        safety_output=$(safety check -r "$project_dir/requirements.txt" --output text 2>&1) || true
        if echo "$safety_output" | grep -qi "vulnerability\|found"; then
            echo "      [safety] Additional findings — run: safety check -r $project_dir/requirements.txt" | tee -a "$LOG_FILE"
        fi
    fi
}

# Add summary to fix script
finalize_fix_script() {
    echo "" >> "$FIX_SCRIPT"
    echo "# --- Summary ---" >> "$FIX_SCRIPT"
    echo 'echo ""' >> "$FIX_SCRIPT"
    echo 'echo "=========================================="' >> "$FIX_SCRIPT"
    echo 'echo "Fix Summary"' >> "$FIX_SCRIPT"
    echo 'echo "=========================================="' >> "$FIX_SCRIPT"
    echo 'echo "  Fixed:  ${#FIXED[@]} projects"' >> "$FIX_SCRIPT"
    echo 'echo "  Failed: ${#FAILED[@]} projects"' >> "$FIX_SCRIPT"
    echo 'if [ ${#FAILED[@]} -gt 0 ]; then' >> "$FIX_SCRIPT"
    echo '    echo ""' >> "$FIX_SCRIPT"
    echo '    echo "Projects needing manual review:"' >> "$FIX_SCRIPT"
    echo '    for p in "${FAILED[@]}"; do echo "    ⚠️  $p"; done' >> "$FIX_SCRIPT"
    echo 'fi' >> "$FIX_SCRIPT"
}

# --- Main ---

projects=$(find_projects "$SCAN_DIR")

if [ -z "$projects" ]; then
    echo "No Python projects found in $SCAN_DIR" | tee -a "$LOG_FILE"
    echo "Tip: Make sure projects have requirements.txt, pyproject.toml, or a virtualenv." | tee -a "$LOG_FILE"
    exit 0
fi

while IFS= read -r project; do
    [ -z "$project" ] && continue
    audit_project "$project"
done <<< "$projects"

finalize_fix_script
chmod +x "$FIX_SCRIPT"

# Summary
echo "" | tee -a "$LOG_FILE"
echo "==================================================================" | tee -a "$LOG_FILE"
echo "SUMMARY" | tee -a "$LOG_FILE"
echo "==================================================================" | tee -a "$LOG_FILE"
echo "  Total projects scanned: $total_projects" | tee -a "$LOG_FILE"
echo -e "  Clean projects:         ${GREEN}$clean_projects ✅${NC}" | tee -a "$LOG_FILE"
echo -e "  Vulnerable projects:    ${RED}$vulnerable_projects ⚠️${NC}" | tee -a "$LOG_FILE"
echo "  Skipped:                $skipped_projects" | tee -a "$LOG_FILE"
echo "  Total vulnerabilities:  $total_vulns" | tee -a "$LOG_FILE"
echo "" | tee -a "$LOG_FILE"
echo "  📝 Log file: $LOG_FILE" | tee -a "$LOG_FILE"

if [ $vulnerable_projects -gt 0 ]; then
    echo "  🔧 Fix script: $FIX_SCRIPT" | tee -a "$LOG_FILE"
    echo "" | tee -a "$LOG_FILE"
    echo "  Run the fix script:" | tee -a "$LOG_FILE"
    echo "    $FIX_SCRIPT           # Safe fixes only" | tee -a "$LOG_FILE"
    echo "    $FIX_SCRIPT --force   # Include breaking changes" | tee -a "$LOG_FILE"
else
    rm -f "$FIX_SCRIPT"
fi

echo "" | tee -a "$LOG_FILE"

# Exit with non-zero if vulnerabilities found (useful for CI)
[ $vulnerable_projects -eq 0 ]
