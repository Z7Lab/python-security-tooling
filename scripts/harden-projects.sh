#!/bin/bash
# Harden Python projects with project-level security configuration
# Adds pyproject.toml security sections, checks version pinning,
# validates lockfiles, and detects dangerous overrides.
#
# These settings travel with the repo and apply on ANY machine,
# even without pip-audit or safety installed.
#
# Usage:
#   ./harden-projects.sh              - Scans current directory
#   ./harden-projects.sh /path/to/dir - Scans specified directory
#   ./harden-projects.sh /path --fix-overrides - Fix dangerous overrides

set -e

# Get the directory to scan
if [ -n "$1" ] && [ "$1" != "--fix-overrides" ]; then
    PROJECTS_DIR="$(cd "$1" && pwd)"
    if [ ! -d "$PROJECTS_DIR" ]; then
        echo "Error: Directory '$1' does not exist"
        exit 1
    fi
    FIX_FLAG="${2:-}"
else
    PROJECTS_DIR="$(pwd)"
    FIX_FLAG="${1:-}"
fi

# Colors
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
RED='\033[0;31m'
NC='\033[0m'

echo "=========================================="
echo "Project-Level Security Hardening"
echo "=========================================="
echo ""
echo "Scanning: $PROJECTS_DIR"
echo ""

# Counters
total=0
hardened=0
already_hardened=0
warnings=0
overrides=0

# Find all Python projects (deduplicated by directory)
find_python_projects() {
    find "$PROJECTS_DIR" -maxdepth 4 -type f \( \
        -name "pyproject.toml" -o \
        -name "requirements.txt" -o \
        -name "setup.py" -o \
        -name "setup.cfg" -o \
        -name "Pipfile" -o \
        -name "poetry.lock" \
    \) 2>/dev/null | \
    while read -r f; do dirname "$f"; done | \
    sort -u | \
    grep -v '__pycache__' | \
    grep -v '/.git/' | \
    grep -v '/node_modules/' | \
    grep -v '/.tox/' | \
    grep -v '/.venv/' | \
    grep -v '/venv/' | \
    grep -v '/.eggs/' || true
}

while IFS= read -r project_dir; do
    [[ -z "$project_dir" ]] && continue

    project_name=$(basename "$project_dir")
    total=$((total + 1))
    project_updated=false

    echo -e "${BLUE}$project_name${NC} ($project_dir)"

    # --- 1. pyproject.toml hardening ---

    pyproject="$project_dir/pyproject.toml"

    if [ -f "$pyproject" ]; then
        sections_added=false

        # Check for [tool.pip-audit] section
        if ! grep -qE '^\[tool\.pip-audit\]' "$pyproject" 2>/dev/null; then
            cat >> "$pyproject" << 'TOML'

[tool.pip-audit]
strict = true
TOML
            sections_added=true
        fi

        # Check for [tool.bandit] section
        if ! grep -qE '^\[tool\.bandit\]' "$pyproject" 2>/dev/null; then
            cat >> "$pyproject" << 'TOML'

[tool.bandit]
exclude_dirs = ["tests", "test", ".venv", "venv"]
severity = "medium"
TOML
            sections_added=true
        fi

        if [ "$sections_added" = true ]; then
            echo -e "   ${GREEN}+ pyproject.toml hardened (added security tool config)${NC}"
            project_updated=true
        else
            echo -e "   ${GREEN}= pyproject.toml already hardened${NC}"
        fi
    else
        echo -e "   ${YELLOW}! No pyproject.toml found${NC}"
        echo -e "      Create one with: touch $project_dir/pyproject.toml"
        warnings=$((warnings + 1))
    fi

    # --- 2. Requirements version pinning check ---

    for req_file in "$project_dir/requirements.txt" "$project_dir"/requirements/*.txt; do
        [ -f "$req_file" ] || continue

        req_name=$(basename "$(dirname "$req_file")")/$(basename "$req_file")
        if [ "$(dirname "$req_file")" = "$project_dir" ]; then
            req_name=$(basename "$req_file")
        fi

        total_deps=0
        pinned_deps=0
        unpinned_lines=""

        while IFS= read -r line; do
            # Skip comments, blank lines, and options
            [[ "$line" =~ ^[[:space:]]*# ]] && continue
            [[ "$line" =~ ^[[:space:]]*$ ]] && continue
            [[ "$line" =~ ^- ]] && continue
            [[ "$line" =~ ^--[a-z] ]] && continue

            total_deps=$((total_deps + 1))

            if echo "$line" | grep -qE '=='; then
                pinned_deps=$((pinned_deps + 1))
            elif echo "$line" | grep -qE '(>=|~=|>|<|!=)'; then
                unpinned_lines="${unpinned_lines}\n      $(grep -n "^${line}$" "$req_file" 2>/dev/null | head -1 || echo "?: $line")"
            else
                # Bare package name with no version specifier
                unpinned_lines="${unpinned_lines}\n      ?: $line (no version specified)"
            fi
        done < "$req_file"

        if [ "$total_deps" -gt 0 ]; then
            if [ "$pinned_deps" -eq "$total_deps" ]; then
                echo -e "   ${GREEN}= $req_name: $pinned_deps/$total_deps deps pinned (==)${NC}"
            else
                unpinned=$((total_deps - pinned_deps))
                echo -e "   ${YELLOW}! $req_name: $unpinned deps not exact-pinned${NC}"
                if [ -n "$unpinned_lines" ]; then
                    echo -e "$unpinned_lines"
                fi
                warnings=$((warnings + 1))
            fi

            # Check for hash entries
            if grep -q '\-\-hash=' "$req_file" 2>/dev/null; then
                echo -e "   ${GREEN}= $req_name uses hash checking${NC}"
            fi
        fi
    done

    # --- 3. Dangerous override check ---

    # Check requirements files for --trusted-host and non-HTTPS index
    for req_file in "$project_dir/requirements.txt" "$project_dir"/requirements/*.txt; do
        [ -f "$req_file" ] || continue
        req_name=$(basename "$req_file")

        if grep -n '\-\-trusted-host' "$req_file" 2>/dev/null | head -3 | while read -r match; do
            echo -e "   ${RED}!! $req_name has --trusted-host ($match) -- HTTPS verification bypassed${NC}"
            return 0
        done; then
            overrides=$((overrides + 1))
            warnings=$((warnings + 1))

            if [ "$FIX_FLAG" = "--fix-overrides" ]; then
                if [[ "$(uname -s)" == Darwin* ]]; then
                    sed -i '' '/--trusted-host/d' "$req_file"
                else
                    sed -i '/--trusted-host/d' "$req_file"
                fi
                echo -e "   ${GREEN}   -> Fixed: --trusted-host lines removed${NC}"
                project_updated=true
            fi
        fi

        if grep -qE '\-\-index-url\s+http://' "$req_file" 2>/dev/null; then
            echo -e "   ${RED}!! $req_name has non-HTTPS --index-url${NC}"
            overrides=$((overrides + 1))
            warnings=$((warnings + 1))

            if [ "$FIX_FLAG" = "--fix-overrides" ]; then
                if [[ "$(uname -s)" == Darwin* ]]; then
                    sed -i '' 's|--index-url http://|--index-url https://|g' "$req_file"
                else
                    sed -i 's|--index-url http://|--index-url https://|g' "$req_file"
                fi
                echo -e "   ${GREEN}   -> Fixed: index-url changed to HTTPS${NC}"
                project_updated=true
            fi
        fi
    done

    # --- 4. Lockfile check ---

    has_lockfile=false
    lockfile_name=""
    if [ -f "$project_dir/poetry.lock" ]; then
        has_lockfile=true
        lockfile_name="poetry.lock"
    elif [ -f "$project_dir/Pipfile.lock" ]; then
        has_lockfile=true
        lockfile_name="Pipfile.lock"
    elif [ -f "$project_dir/requirements.in" ] && [ -f "$project_dir/requirements.txt" ]; then
        has_lockfile=true
        lockfile_name="requirements.txt (compiled from requirements.in)"
    fi

    if [ "$has_lockfile" = true ]; then
        # Check if lockfile is git-tracked
        actual_file=$(echo "$lockfile_name" | cut -d' ' -f1)
        if git -C "$project_dir" ls-files --error-unmatch "$actual_file" &>/dev/null 2>&1; then
            echo -e "   ${GREEN}= $lockfile_name committed${NC}"
        else
            echo -e "   ${YELLOW}! $lockfile_name exists but is NOT committed${NC}"
            echo -e "      Run: cd $project_dir && git add $actual_file"
            warnings=$((warnings + 1))
        fi
    else
        echo -e "   ${YELLOW}! No lockfile found${NC}"
        echo -e "      For poetry: poetry lock"
        echo -e "      For pipenv: pipenv lock"
        echo -e "      For pip-tools: pip-compile requirements.in"
        warnings=$((warnings + 1))
    fi

    # --- 5. Virtual environment check ---

    venv_found=false
    for v in "$project_dir/.venv" "$project_dir/venv" "$project_dir/env"; do
        if [ -d "$v" ]; then
            venv_name=$(basename "$v")
            venv_found=true

            # Check if it's gitignored
            if [ -f "$project_dir/.gitignore" ] && grep -qE "^${venv_name}/?$|^\*\*/${venv_name}/?$" "$project_dir/.gitignore" 2>/dev/null; then
                echo -e "   ${GREEN}= $venv_name exists and is gitignored${NC}"
            else
                echo -e "   ${YELLOW}! $venv_name exists but may not be gitignored${NC}"
                echo -e "      Add '$venv_name/' to $project_dir/.gitignore"
                warnings=$((warnings + 1))
            fi
            break
        fi
    done

    if [ "$venv_found" = false ]; then
        echo -e "   ${YELLOW}! No virtual environment found${NC}"
        echo -e "      Run: cd $project_dir && python3 -m venv .venv"
        warnings=$((warnings + 1))
    fi

    # --- 6. .gitignore check: security files should NOT be gitignored ---

    if [ -f "$project_dir/.gitignore" ]; then
        for important_file in pyproject.toml requirements.txt; do
            if grep -qE "^${important_file}$" "$project_dir/.gitignore" 2>/dev/null; then
                echo -e "   ${RED}!! $important_file is gitignored -- security config won't travel with repo${NC}"
                echo -e "      Remove '$important_file' from .gitignore"
                warnings=$((warnings + 1))
            fi
        done
    fi

    # Update counters
    if [ "$project_updated" = true ]; then
        hardened=$((hardened + 1))
    else
        already_hardened=$((already_hardened + 1))
    fi

    echo ""

done < <(find_python_projects)

# Summary
echo "=========================================="
echo "SUMMARY"
echo "=========================================="
echo "Total projects:   $total"
echo -e "Hardened (new):   $hardened"
echo -e "Already hardened: $already_hardened"

if [ $overrides -gt 0 ]; then
    echo -e "${RED}Overrides found:  $overrides${NC}"
fi

if [ $warnings -gt 0 ]; then
    echo -e "${YELLOW}Warnings:         $warnings${NC}"
fi

echo ""

if [ $total -eq 0 ]; then
    echo "No Python projects found in $PROJECTS_DIR"
    echo ""
    echo "Usage: ./scripts/harden-projects.sh /path/to/your/projects"
    exit 0
fi

echo "What project-level hardening protects (even WITHOUT security tooling):"
echo "  Pinned versions (==)      Prevents dependency drift on future installs"
echo "  Hash checking             Ensures exact bytes match what was audited"
echo "  pyproject.toml config     Enables pip-audit and bandit with consistent settings"
echo ""

if [ $warnings -gt 0 ]; then
    echo "Fix warnings above for full protection:"
    echo "  - Unpinned deps: pip freeze, then replace >= with == in requirements.txt"
    echo "  - Missing lockfiles: pip-compile requirements.in (requires pip-tools)"
    echo "  - Missing venvs: python3 -m venv .venv"
    echo "  - Uncommitted lockfiles: git add <lockfile>"
    echo ""
fi

if [ $overrides -gt 0 ]; then
    echo "To force-fix dangerous overrides:"
    echo "  ./scripts/harden-projects.sh $PROJECTS_DIR --fix-overrides"
    echo ""
fi

echo "Next steps:"
echo "  1. Commit pyproject.toml changes to each project"
echo "  2. Commit any lockfiles that aren't tracked"
echo "  3. Pin all dependencies with exact versions (==)"
echo "  4. Consider adding hash checking with pip-compile --generate-hashes"
echo ""
echo "Limitations:"
echo "  - Poetry and Pipenv have their own config formats for some settings."
echo "    The pyproject.toml [tool.*] sections work with pip-audit and bandit"
echo "    regardless of which package manager you use."
echo "  - Projects using setup.py only (no pyproject.toml) are detected but"
echo "    not hardened. Consider migrating to pyproject.toml."
echo ""
