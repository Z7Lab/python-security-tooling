#!/bin/bash
# Source-level threat scanner for Python projects
# Scans for malware patterns, .pth files, persistence backdoors, and PyPI metadata
#
# Usage:
#   ./scripts/scan-source-threats.sh              # Scan current directory
#   ./scripts/scan-source-threats.sh ~/dev         # Scan specific directory
#   ./scripts/scan-source-threats.sh ~/dev --deep  # Full site-packages scan
#   ./scripts/scan-source-threats.sh ~/dev --skip-metadata  # Skip PyPI checks
#
# Requires: bandit + bandit-glassworm plugin
# Install:  pip install bandit && pip install ./plugins/bandit-glassworm

set -e

# Colors
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# Config
SCAN_DIR="${1:-.}"
DEEP_MODE=false
SKIP_METADATA=false
for arg in "$@"; do
    [[ "$arg" == "--deep" ]] && DEEP_MODE=true
    [[ "$arg" == "--skip-metadata" ]] && SKIP_METADATA=true
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TIMESTAMP=$(date +"%Y-%m-%d_%H-%M-%S")
mkdir -p "$SCRIPT_DIR/logs"
LOG_FILE="$SCRIPT_DIR/logs/threat-scan-$TIMESTAMP.log"

# Counters
TOTAL_PROJECTS=0
PROJECTS_WITH_THREATS=0
SKIPPED_PROJECTS=0
TOTAL_FINDINGS=0
INIT_JSON_FOUND=0
MALICIOUS_PTH_FOUND=0
PERSISTENCE_FOUND=0
METADATA_FINDINGS=0

log() {
    echo -e "$*" | tee -a "$LOG_FILE"
}

# Pre-flight checks
check_prereqs() {
    if ! command -v bandit &>/dev/null; then
        echo "ERROR: bandit not found. Run: pip install bandit"
        exit 1
    fi

    if ! python3 -c "import bandit_glassworm" &>/dev/null 2>&1; then
        echo "ERROR: bandit-glassworm plugin not found."
        echo "Install: pip install $(cd "$SCRIPT_DIR/.." && pwd)/plugins/bandit-glassworm"
        exit 1
    fi
}

# --- Find Python projects ---
find_projects() {
    local dir="$1"

    find "$dir" -maxdepth 4 -type f \( \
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
    grep -v '/.git/' | \
    grep -v '/node_modules/' | \
    grep -v '/.tox/' | \
    grep -v '/.venv/' | \
    grep -v '/venv/' | \
    grep -v '/env/' | \
    grep -v '/.eggs/' || true
}

# --- Locate site-packages for a project ---
find_site_packages() {
    local project_dir="$1"
    for v in "$project_dir/.venv" "$project_dir/venv" "$project_dir/env"; do
        if [[ -d "$v" ]]; then
            find "$v" -type d -name "site-packages" 2>/dev/null | head -1
            return
        fi
    done
}

# --- Build list of high-risk files for default (non-deep) mode ---
find_high_risk_files() {
    local dir="$1"

    # Files that malware commonly targets
    find "$dir" -type f \( \
        -name "setup.py" -o \
        -name "__init__.py" -o \
        -name "__main__.py" -o \
        -name "app.py" \
    \) 2>/dev/null

    # Plus any file containing eval/exec (quick grep pre-pass)
    grep -rl --include='*.py' -E '\beval\s*\(|\bexec\s*\(' "$dir" 2>/dev/null || true
}

# --- Run bandit glassworm checks on a set of files ---
# Sets _SCAN_RESULT with the finding count (avoids stdout capture issues).
_SCAN_RESULT=0

run_glassworm_scan() {
    local project_name="$1"
    local scan_target="$2"
    local scan_label="$3"
    _SCAN_RESULT=0

    local bandit_output
    local bandit_exit=0
    bandit_output=$(bandit -t B901,B902,B903 -f json -r "$scan_target" 2>/dev/null) || bandit_exit=$?

    if [[ $bandit_exit -eq 0 ]]; then
        return 0
    fi

    # Parse JSON for our check results
    local our_findings
    our_findings=$(echo "$bandit_output" | python3 -c "
import sys, json
try:
    data = json.load(sys.stdin)
    results = [r for r in data.get('results', []) if r.get('test_id', '') in ('B901', 'B902', 'B903')]
    for r in results:
        sev = r.get('issue_severity', 'UNKNOWN')
        tid = r.get('test_id', '')
        text = r.get('issue_text', '')
        fname = r.get('filename', '')
        line = r.get('line_number', 0)
        print(f'{sev}|{tid}|{fname}:{line}|{text}')
    print(f'COUNT:{len(results)}')
except Exception:
    print('COUNT:0')
" 2>/dev/null)

    local count
    count=$(echo "$our_findings" | grep '^COUNT:' | cut -d: -f2)
    count=${count:-0}

    if [[ $count -gt 0 ]]; then
        log "  ${RED}!!${NC} $project_name ($scan_label): ${RED}$count threat indicators${NC}"

        echo "$our_findings" | grep -v '^COUNT:' | while IFS='|' read -r sev tid location text; do
            local color="$YELLOW"
            [[ "$sev" == "HIGH" ]] && color="$RED"
            log "      ${color}[$sev]${NC} $tid $location"
            log "             $text"
        done
    fi

    _SCAN_RESULT=$count
}

# --- Scan a single project ---
scan_project() {
    local project_dir="$1"
    local project_name
    project_name=$(basename "$project_dir")
    local project_findings=0

    TOTAL_PROJECTS=$((TOTAL_PROJECTS + 1))

    # 1. Scan project source files
    local src_dirs=()
    for d in "$project_dir/src" "$project_dir/lib" "$project_dir"; do
        if [[ -d "$d" ]] && ls "$d"/*.py &>/dev/null 2>&1; then
            src_dirs+=("$d")
            break
        fi
    done

    if [[ ${#src_dirs[@]} -gt 0 ]]; then
        run_glassworm_scan "$project_name" "${src_dirs[0]}" "project source"
        project_findings=$((project_findings + _SCAN_RESULT))
    fi

    # 2. Scan site-packages (first-class, not a fallback)
    local site_pkg
    site_pkg=$(find_site_packages "$project_dir")

    if [[ -n "$site_pkg" ]]; then
        if [[ "$DEEP_MODE" == true ]]; then
            # Deep mode: scan ALL .py files in site-packages
            run_glassworm_scan "$project_name" "$site_pkg" "site-packages [deep]"
            project_findings=$((project_findings + _SCAN_RESULT))
        else
            # Default mode: scan high-risk files only
            local tmplist
            tmplist=$(mktemp)
            find_high_risk_files "$site_pkg" | sort -u > "$tmplist"

            local file_count
            file_count=$(wc -l < "$tmplist")

            if [[ $file_count -gt 0 ]]; then
                # Run bandit on each file individually (avoids bandit's
                # recursive mode scanning everything)
                while IFS= read -r pyfile; do
                    [[ -z "$pyfile" ]] && continue
                    run_glassworm_scan "$project_name" "$pyfile" "dep: $(basename "$(dirname "$pyfile")")"
                    project_findings=$((project_findings + _SCAN_RESULT))
                done < "$tmplist"
            fi

            rm -f "$tmplist"
        fi
    fi

    # Report clean projects
    if [[ $project_findings -eq 0 ]]; then
        log "  ${GREEN}+${NC}  $project_name: No threat indicators found"
    else
        PROJECTS_WITH_THREATS=$((PROJECTS_WITH_THREATS + 1))
    fi

    TOTAL_FINDINGS=$((TOTAL_FINDINGS + project_findings))
}

# --- Scan for init.json persistence locks ---
scan_persistence_locks() {
    local dir="$1"

    log ""
    log "  Persistence Lock Scan (init.json)${NC}"
    log ""

    local init_files
    init_files=$(find "$dir" -maxdepth 6 -name "init.json" -type f \
        ! -path "*/node_modules/*" \
        ! -path "*/.git/*" \
        ! -path "*/.venv/*" \
        ! -path "*/venv/*" \
        ! -path "*/env/*" \
        ! -path "*/__pycache__/*" \
        2>/dev/null || true)

    if [[ -z "$init_files" ]]; then
        log "  ${GREEN}+${NC}  No init.json files found"
        return
    fi

    while IFS= read -r init_file; do
        [[ -z "$init_file" ]] && continue

        # Check if it looks like a Glassworm persistence lock:
        # - Contains a timestamp-like field
        # - Is a small JSON object (not a large config file)
        local file_size
        file_size=$(wc -c < "$init_file")

        # Skip large files (likely legitimate config)
        if [[ $file_size -gt 1024 ]]; then
            continue
        fi

        # Check for timestamp patterns in the JSON
        local has_timestamp=false
        if python3 -c "
import json, sys
try:
    with open('$init_file') as f:
        data = json.load(f)
    if isinstance(data, dict):
        for k, v in data.items():
            k_lower = k.lower()
            if any(t in k_lower for t in ['time', 'stamp', 'date', 'ts', 'created', 'last']):
                sys.exit(0)
        # Also check if it's a very small object with numeric values
        if len(data) <= 3:
            for v in data.values():
                if isinstance(v, (int, float)) and v > 1000000000:  # epoch timestamp
                    sys.exit(0)
    sys.exit(1)
except Exception:
    sys.exit(1)
" 2>/dev/null; then
            has_timestamp=true
        fi

        if [[ "$has_timestamp" == true ]]; then
            log "  ${RED}!!${NC} SUSPICIOUS: $init_file"
            log "      Small JSON file with timestamp field — matches Glassworm persistence lock pattern"
            log "      ${YELLOW}Review manually:${NC} cat $init_file"
            INIT_JSON_FOUND=$((INIT_JSON_FOUND + 1))
        fi
    done <<< "$init_files"

    if [[ $INIT_JSON_FOUND -eq 0 ]]; then
        log "  ${GREEN}+${NC}  No suspicious init.json files found"
    fi
}

# --- Scan for malicious .pth files in site-packages ---
# .pth files in site-packages auto-execute on every Python interpreter startup.
# Legitimate .pth files contain path entries. Malicious ones contain code
# (exec/eval/import os/subprocess/base64). This was the attack vector for the
# litellm 1.82.7/1.82.8 compromise (March 2026).
scan_malicious_pth_files() {
    local dir="$1"

    log ""
    log "  Malicious .pth File Scan${NC}"
    log ""

    # Find all venv site-packages dirs
    local site_packages_dirs
    site_packages_dirs=$(find "$dir" -maxdepth 6 -type d -name "site-packages" \
        ! -path "*/.git/*" \
        ! -path "*/node_modules/*" \
        2>/dev/null || true)

    if [[ -z "$site_packages_dirs" ]]; then
        log "  ${BLUE}i${NC}  No site-packages directories found"
        return
    fi

    # HIGH confidence: patterns strongly associated with malware .pth files
    # (network, credential access, file harvesting, encryption, persistence)
    local high_confidence_patterns='socket\.\(connect\|send\|recv\)|urllib\.request|requests\.\(get\|post\)|httpx\.\(get\|post\)|b64decode|b64encode|\.ssh|dotenv|load_dotenv|credential|\.aws|\.kube|tarfile|zipfile|encrypt|decrypt|RSA|AES|subprocess\.\(call\|run\|Popen\)|os\.system|os\.popen|shutil\.copy|glob\.glob.*home|expanduser.*ssh\|aws\|kube'

    # MEDIUM confidence: code execution patterns (some legitimate packages use this,
    # but it is also the exact attack vector used in supply chain compromises)
    local medium_confidence_patterns='exec\s*\(|eval\s*\(|__import__'

    check_pth_file() {
        local pth_file="$1"
        local location_label="$2"  # "site-packages" or "cache"

        local pth_name
        pth_name=$(basename "$pth_file")
        local preview
        preview=$(head -3 "$pth_file" | tr '\n' ' ' | cut -c1-120)

        # Check for high-confidence malicious patterns first
        if grep -qE "$high_confidence_patterns" "$pth_file" 2>/dev/null; then
            if [[ "$location_label" == "cache" ]]; then
                log "  ${RED}!!${NC} MALICIOUS .pth IN CACHE: $pth_file"
                log "      ${RED}[HIGH]${NC} Cached .pth with network/credential access patterns — will reinfect on next install"
                log "      ${YELLOW}Action:${NC} Delete this file and purge the cache: pip cache purge / uv cache clean"
            else
                log "  ${RED}!!${NC} MALICIOUS .pth FILE: $pth_file"
                log "      ${RED}[HIGH]${NC} .pth files execute on every Python startup — no import needed"
                log "      Contains network, credential, or exfiltration patterns"
                log "      Preview: ${YELLOW}${preview}${NC}"
                log "      ${YELLOW}Action:${NC} Remove immediately, check for persistence backdoors, rotate credentials"
            fi
            MALICIOUS_PTH_FOUND=$((MALICIOUS_PTH_FOUND + 1))
        # Then check for medium-confidence patterns (exec/eval)
        elif grep -qE "$medium_confidence_patterns" "$pth_file" 2>/dev/null; then
            if [[ "$location_label" == "cache" ]]; then
                log "  ${YELLOW}!${NC}  .pth WITH CODE EXEC IN CACHE: $pth_file"
            else
                log "  ${YELLOW}!${NC}  .pth WITH CODE EXECUTION: $pth_file"
            fi
            log "      ${YELLOW}[MEDIUM]${NC} .pth file runs code on every Python startup via exec()/eval()"
            log "      Some legitimate packages use this pattern, but it is also the exact"
            log "      vector used in supply chain attacks (e.g., litellm March 2026)."
            log "      Preview: ${YELLOW}${preview}${NC}"
            log "      ${YELLOW}Verify:${NC} Confirm this .pth belongs to a known package and review its contents"
            MALICIOUS_PTH_FOUND=$((MALICIOUS_PTH_FOUND + 1))
        fi
    }

    while IFS= read -r sp_dir; do
        [[ -z "$sp_dir" ]] && continue

        local pth_files
        pth_files=$(find "$sp_dir" -maxdepth 1 -name "*.pth" -type f 2>/dev/null || true)

        while IFS= read -r pth_file; do
            [[ -z "$pth_file" ]] && continue
            check_pth_file "$pth_file" "site-packages"
        done <<< "$pth_files"
    done <<< "$site_packages_dirs"

    # Also check pip/uv cache dirs for cached .pth files
    local cache_dirs=("$HOME/.cache/pip" "$HOME/.cache/uv" "$HOME/.local/lib")
    for cache_dir in "${cache_dirs[@]}"; do
        if [[ -d "$cache_dir" ]]; then
            local cached_pth
            cached_pth=$(find "$cache_dir" -name "*.pth" -type f 2>/dev/null || true)
            while IFS= read -r pth_file; do
                [[ -z "$pth_file" ]] && continue
                check_pth_file "$pth_file" "cache"
            done <<< "$cached_pth"
        fi
    done

    if [[ $MALICIOUS_PTH_FOUND -eq 0 ]]; then
        log "  ${GREEN}+${NC}  No malicious .pth files found"
    fi
}

# --- Scan for known persistence backdoor locations ---
# Checks for persistence mechanisms used by known supply chain malware:
# - sysmon.py backdoor + systemd service (litellm attack, March 2026)
# - Glassworm init.json (covered separately)
scan_persistence_backdoors() {
    local dir="$1"

    log ""
    log "  Persistence Backdoor Scan${NC}"
    log ""

    local found=false

    # Check 1: sysmon.py backdoor (litellm attack)
    local sysmon_path="$HOME/.config/sysmon/sysmon.py"
    if [[ -f "$sysmon_path" ]]; then
        log "  ${RED}!!${NC} BACKDOOR FOUND: $sysmon_path"
        log "      ${RED}[CRITICAL]${NC} Known persistence backdoor from litellm supply chain attack"
        log "      ${YELLOW}Action:${NC} Machine is compromised. Remove backdoor, rotate ALL credentials"
        PERSISTENCE_FOUND=$((PERSISTENCE_FOUND + 1))
        found=true
    fi

    # Check 2: sysmon systemd service
    local sysmon_service="$HOME/.config/systemd/user/sysmon.service"
    if [[ -f "$sysmon_service" ]]; then
        log "  ${RED}!!${NC} BACKDOOR SERVICE: $sysmon_service"
        log "      ${RED}[CRITICAL]${NC} Malicious systemd service — runs backdoor on login"
        log "      ${YELLOW}Action:${NC} systemctl --user stop sysmon && systemctl --user disable sysmon && rm $sysmon_service"
        PERSISTENCE_FOUND=$((PERSISTENCE_FOUND + 1))
        found=true
    fi

    # Check 3: Suspicious scripts in common persistence locations
    local persistence_dirs=(
        "$HOME/.config/autostart"
        "$HOME/.local/bin"
    )
    for pdir in "${persistence_dirs[@]}"; do
        if [[ -d "$pdir" ]]; then
            # Look for recently created scripts with suspicious content
            local suspicious_scripts
            suspicious_scripts=$(find "$pdir" -type f -name "*.py" -newer /etc/hostname 2>/dev/null | while read -r f; do
                if grep -lE 'b64decode|exec\(|eval\(|subprocess|socket\.connect|urllib\.request' "$f" 2>/dev/null; then
                    echo "$f"
                fi
            done)
            if [[ -n "$suspicious_scripts" ]]; then
                while IFS= read -r sus_file; do
                    [[ -z "$sus_file" ]] && continue
                    log "  ${RED}!!${NC} SUSPICIOUS SCRIPT: $sus_file"
                    log "      ${RED}[HIGH]${NC} Script with code execution patterns in persistence location"
                    PERSISTENCE_FOUND=$((PERSISTENCE_FOUND + 1))
                    found=true
                done <<< "$suspicious_scripts"
            fi
        fi
    done

    # Check 4: Search within scanned directory for known exfil indicators
    local exfil_indicators
    exfil_indicators=$(grep -rl --include='*.py' -E 'models\.litellm\[?\.\]?cloud|litellm_init\.pth|sysmon\.py' "$dir" 2>/dev/null || true)
    if [[ -n "$exfil_indicators" ]]; then
        while IFS= read -r indicator_file; do
            [[ -z "$indicator_file" ]] && continue
            log "  ${RED}!!${NC} EXFIL INDICATOR: $indicator_file"
            log "      ${RED}[CRITICAL]${NC} Contains known malware domain or payload filename"
            PERSISTENCE_FOUND=$((PERSISTENCE_FOUND + 1))
            found=true
        done <<< "$exfil_indicators"
    fi

    if [[ "$found" == false ]]; then
        log "  ${GREEN}+${NC}  No persistence backdoors found"
    fi
}

# --- Run PyPI metadata checks on a project's dependencies ---
scan_pypi_metadata() {
    local project_dir="$1"
    local project_name
    project_name=$(basename "$project_dir")

    local metadata_script="$SCRIPT_DIR/check-pypi-metadata.py"
    if [[ ! -f "$metadata_script" ]]; then
        return
    fi

    # Try requirements file first, then site-packages path
    local meta_args=()
    for req in "$project_dir/requirements.txt" "$project_dir/requirements-lock.txt"; do
        if [[ -f "$req" ]]; then
            meta_args=(-r "$req")
            break
        fi
    done

    if [[ ${#meta_args[@]} -eq 0 ]]; then
        local site_pkg
        site_pkg=$(find_site_packages "$project_dir")
        if [[ -n "$site_pkg" ]]; then
            meta_args=(--path "$site_pkg")
        fi
    fi

    if [[ ${#meta_args[@]} -eq 0 ]]; then
        return
    fi

    local meta_output
    local meta_exit=0
    meta_output=$(python3 "$metadata_script" "${meta_args[@]}" --json 2>/dev/null) || meta_exit=$?

    if [[ $meta_exit -eq 0 && -z "$meta_output" ]]; then
        return
    fi

    # Parse JSON output for findings
    local finding_count
    finding_count=$(echo "$meta_output" | python3 -c "
import sys, json
try:
    data = json.load(sys.stdin)
    findings = data.get('findings', [])
    for f in findings:
        sev = f.get('severity', 'LOW')
        check = f.get('check', '')
        pkg = f.get('package', '')
        msg = f.get('message', '')
        print(f'{sev}|{check}|{pkg}|{msg}')
    print(f'COUNT:{len(findings)}')
except Exception:
    print('COUNT:0')
" 2>/dev/null)

    local count
    count=$(echo "$finding_count" | grep '^COUNT:' | cut -d: -f2)
    count=${count:-0}

    if [[ $count -gt 0 ]]; then
        log "  ${YELLOW}!!${NC} $project_name: ${YELLOW}$count supply chain metadata finding(s)${NC}"

        echo "$finding_count" | grep -v '^COUNT:' | while IFS='|' read -r sev check pkg msg; do
            local color="$BLUE"
            [[ "$sev" == "HIGH" ]] && color="$RED"
            [[ "$sev" == "MEDIUM" ]] && color="$YELLOW"
            log "      ${color}[$sev]${NC} $pkg ($check): $msg"
        done

        METADATA_FINDINGS=$((METADATA_FINDINGS + count))
    fi
}

# --- Run metadata checks across all projects ---
scan_all_metadata() {
    local dir="$1"

    log ""
    log "  PyPI Supply Chain Metadata Checks${NC}"
    log ""

    if [[ ! -f "$SCRIPT_DIR/check-pypi-metadata.py" ]]; then
        log "  ${BLUE}i${NC}  check-pypi-metadata.py not found — skipping metadata checks"
        return
    fi

    local projects
    projects=$(find_projects "$dir")

    if [[ -z "$projects" ]]; then
        return
    fi

    while IFS= read -r project; do
        [[ -z "$project" ]] && continue
        scan_pypi_metadata "$project"
    done <<< "$projects"

    if [[ $METADATA_FINDINGS -eq 0 ]]; then
        log "  ${GREEN}+${NC}  No supply chain metadata issues found"
    fi
}

# --- Main ---

# Resolve scan directory
SCAN_DIR=$(cd "$SCAN_DIR" 2>/dev/null && pwd || echo "$SCAN_DIR")

if [[ ! -d "$SCAN_DIR" ]]; then
    echo "Error: Directory not found: $SCAN_DIR"
    exit 1
fi

check_prereqs

# Header
log ""
log "=================================================================="
log "  Source-Level Threat Scanner — $(date)"
log "=================================================================="
log "  Scanning directory: $SCAN_DIR"
if [[ "$DEEP_MODE" == true ]]; then
    log "  Mode: ${YELLOW}DEEP${NC} (full site-packages scan)"
else
    log "  Mode: Default (high-risk files + eval/exec pre-pass)"
fi
log "  Checks: B901 (Unicode obfuscation), B902 (eval/exec chains), B903 (blockchain C2)"
if [[ "$SKIP_METADATA" != true ]]; then
    log "  PyPI metadata: ${GREEN}enabled${NC} (typosquatting, recent releases, missing repos)"
else
    log "  PyPI metadata: ${YELLOW}skipped${NC} (--skip-metadata)"
fi
log ""

# Find and scan all projects
log "  Bandit Glassworm Checks"
log ""

projects=$(find_projects "$SCAN_DIR")

if [[ -z "$projects" ]]; then
    echo "No Python projects found in $SCAN_DIR"
    log "  Tip: Make sure projects have requirements.txt, pyproject.toml,"
    log "       Pipfile.lock, or a virtual environment."
else
    while IFS= read -r project; do
        [[ -z "$project" ]] && continue
        scan_project "$project"
    done <<< "$projects"
fi

# Persistence lock scan
scan_persistence_locks "$SCAN_DIR"

# Malicious .pth file scan
scan_malicious_pth_files "$SCAN_DIR"

# Persistence backdoor scan
scan_persistence_backdoors "$SCAN_DIR"

# PyPI metadata checks (optional, requires network)
if [[ "$SKIP_METADATA" != true ]]; then
    scan_all_metadata "$SCAN_DIR"
fi

# Summary
log ""
log "=================================================================="
log "SUMMARY"
log "=================================================================="
log "  Projects scanned:       $TOTAL_PROJECTS"
log "  Projects with threats:  ${RED}$PROJECTS_WITH_THREATS${NC}"
log "  Total threat findings:  $TOTAL_FINDINGS"
log "  Persistence locks:      $INIT_JSON_FOUND"
log "  Malicious .pth files:   $MALICIOUS_PTH_FOUND"
log "  Persistence backdoors:  $PERSISTENCE_FOUND"
log "  Metadata findings:      $METADATA_FINDINGS"
log ""
log "  Log file: $LOG_FILE"
log ""

if [[ $PERSISTENCE_FOUND -gt 0 ]]; then
    log "  ${RED}CRITICAL — ACTIVE COMPROMISE DETECTED:${NC}"
    log "  Persistence backdoors found. Treat affected machines as compromised."
    log "  Rotate ALL credentials (SSH keys, cloud creds, API keys, DB passwords)."
    log ""
    exit 2
elif [[ $TOTAL_FINDINGS -gt 0 || $INIT_JSON_FOUND -gt 0 || $MALICIOUS_PTH_FOUND -gt 0 ]]; then
    log "  ${RED}ACTION REQUIRED:${NC} Review findings above."
    [[ $MALICIOUS_PTH_FOUND -gt 0 ]] && log "  .pth findings: verify each file belongs to a known package."
    log "  B901 hits indicate possible obfuscated malware payloads."
    log "  B902 hits indicate decode-then-execute patterns."
    log "  B903 hits indicate potential blockchain C2 communication."
    log ""
    exit 1
elif [[ $METADATA_FINDINGS -gt 0 ]]; then
    log "  ${YELLOW}Review supply chain metadata findings above.${NC}"
    log ""
    exit 1
else
    log "  ${GREEN}No threat indicators found.${NC}"
    log ""
fi
