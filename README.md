# python-security-tooling

**Automated security hardening and threat detection** for the Python ecosystem. Scans for known CVEs, source-level malware patterns (Glassworm-style Unicode obfuscation, eval/exec chains, blockchain C2), malicious `.pth` files, persistence backdoors, and hardens pip configuration for supply chain protection.

Inspired by [Z7Lab/npm-security-tooling](https://github.com/Z7Lab/npm-security-tooling) — this is the Python equivalent.

**Why this tool?** Python's ecosystem faces the same supply chain risks as npm — typosquatting, malicious packages, dependency confusion, known CVEs, and now a new generation of attacks that hide payloads using invisible Unicode characters, use blockchain transactions as unblockable C2 channels, and weaponize `.pth` files for code execution on every Python startup. This project bundles hardening + CVE scanning + source-level threat detection into one setup.

## 🛡️ How It Works

### Core Protection: pip-audit (Primary Defense)

[**pip-audit**](https://github.com/pypa/pip-audit) scans installed packages and requirements files against the [Python Advisory Database](https://github.com/pypa/advisory-database):

- ✅ Scans `requirements.txt`, `pyproject.toml`, `Pipfile.lock`, and installed environments
- ✅ Backed by Google's open-source security team and Trail of Bits
- ✅ Can auto-fix vulnerabilities by upgrading to patched versions

### Source-Level Threat Detection: bandit-glassworm

[**Bandit**](https://github.com/PyCQA/bandit) is a widely-used static analysis tool for finding common security issues in Python code (hardcoded passwords, SQL injection, insecure functions, etc.). **bandit-glassworm** is a custom bandit plugin that adds three checks targeting supply chain malware patterns seen in attacks like Glassworm (which used invisible Unicode characters to hide payloads in PyPI packages). See [plugins/bandit-glassworm/](plugins/bandit-glassworm/) for full details.

Checks added:

| Check | ID | What it detects |
|---|---|---|
| Unicode obfuscation | B901 | Invisible variation selector characters packed into strings (Glassworm payload hiding) |
| Eval/exec chains | B902 | `eval()`/`exec()` with decode/decompress/base64/marshal arguments (in-memory execution) |
| Blockchain C2 | B903 | Hardcoded wallet addresses and RPC endpoints in non-blockchain packages (dead-drop C2) |

### Supply Chain Metadata Checks

**check-pypi-metadata.py** cross-references installed packages against PyPI metadata to flag suspicious patterns:

| Check | Severity | What it detects |
|---|---|---|
| Typosquatting | HIGH | Package name suspiciously similar to a popular package (Levenshtein distance) |
| Recent release | MEDIUM | Current version published within the last 7 days |
| Not on PyPI | HIGH/MEDIUM | Installed package not found on PyPI — may have been pulled due to compromise (HIGH if version is installed) |
| Missing repository | LOW | No source repository URL in package metadata |
| Few releases | LOW | Fewer than 3 releases on PyPI (new or low-activity package) |
| No maintainer | LOW | No author or maintainer information in metadata |

Uses only Python stdlib — no extra dependencies needed.

### Configuration Hardening

The setup script hardens your global pip configuration:

- ✅ Locks index to PyPI HTTPS only (prevents dependency confusion)
- ✅ Sets network timeouts
- ✅ Enables compile-on-install (catches issues early)
- ✅ Optional: [safety](https://github.com/pyupio/safety) for an additional vulnerability database

### Coverage Matrix

| Threat | Installed Packages | Requirements Files | Your Source Code |
|---|---|---|---|
| Known CVEs | pip-audit | pip-audit | N/A |
| Additional CVE DB | safety (optional) | safety (optional) | N/A |
| Code security issues | N/A | N/A | bandit |
| Unicode obfuscation | bandit-glassworm | N/A | bandit-glassworm |
| Eval/exec chains | bandit-glassworm | N/A | bandit-glassworm |
| Blockchain C2 | bandit-glassworm | N/A | bandit-glassworm |
| Malicious .pth files | scan-source-threats | N/A | N/A |
| Persistence backdoors | scan-source-threats | N/A | N/A |
| Supply chain metadata | check-pypi-metadata | check-pypi-metadata | N/A |

## Contents

- `scripts/`
  - **`setup-security.sh`** — Automated setup: installs tools, hardens pip config, creates aliases
  - **`audit-all-projects.sh`** — Scans all Python projects for known CVEs, generates logs and fix scripts
  - **`scan-source-threats.sh`** — Source-level threat scanner: Glassworm checks, .pth file detection, persistence backdoors, PyPI metadata
  - **`check-pypi-metadata.py`** — Standalone PyPI supply chain metadata checker (typosquatting, recent releases, missing repos)
  - **`verify-security.sh`** — Verifies that all tools, plugins, and config are active
  - **`harden-projects.sh`** — Adds project-level security config (pyproject.toml tool sections, version pinning checks, lockfile validation)
- `plugins/`
  - **`bandit-glassworm/`** — Pip-installable bandit plugin with B901/B902/B903 checks
- `configs/`
  - **`bandit-security.yaml`** — Standalone bandit security config (doesn't interfere with project configs)
- `docs/`
  - **`PYTHON-SECURITY-GUIDE.md`** — Complete guide covering vulnerability scanning, threat detection, hardening, and best practices

## Quick Start

### 📦 Installation

Requires Python 3.9+ and pip.

**Recommended location** (matches other devtools):

```bash
cd ~
mkdir -p devtools
cd devtools

git clone https://github.com/Z7Lab/python-security-tooling.git
cd python-security-tooling
```

### 1. Initial Setup (Run Once)

**ONE COMMAND** — Everything is automated:

```bash
./scripts/setup-security.sh
```

**The script will:**

1. ✅ Detect your Python version and OS
2. ✅ Install pip-audit (required)
3. ✅ Harden your global pip configuration
4. ✅ Ask if you want safety (additional vulnerability DB)
5. ✅ Ask if you want bandit (static code analysis)
6. ✅ Install bandit-glassworm plugin (Glassworm threat detection, if bandit was installed)
7. ✅ Set up shell aliases
8. ✅ Back up all configs before changes

**You just answer the prompts** — the script does everything else.

```bash
# Restart your terminal after setup:
source ~/.bashrc   # or ~/.zshrc on macOS

# Verify everything is working:
./scripts/verify-security.sh
```

**Expected output (all checks passing):**

```
==========================================
Security Verification Check
==========================================

[1/5] pip-audit (Primary Vulnerability Scanner)
  PASS  pip-audit installed (2.7.3)
  PASS  pip-audit version current (2.7.3)

[2/5] pip Configuration
  PASS  pip.conf exists
  PASS  pip: index-url locked to PyPI HTTPS
  PASS  pip: no trusted-host overrides (HTTPS enforced)
  ...

[3/5] Optional Security Tools
  PASS  safety installed (3.x.x)
  PASS  bandit installed (1.x.x)
  PASS  bandit-glassworm installed (0.1.0) -- Glassworm threat detection (B901/B902/B903)

[4/5] Shell Integration
  PASS  Shell integration sourced in .bashrc
  PASS  py-audit alias configured
  ...

[5/5] Coverage Summary
  ...

==========================================
Summary
==========================================
  PASS: 14  WARN: 0  FAIL: 0

All checks passed.
```

**Plugin only:** If you already have bandit and just want the Glassworm checks:

```bash
pip install bandit
pip install ./plugins/bandit-glassworm

# Verify
bandit -t B901,B902,B903 -r your-project/
```

### 2. Regular Security Audits

Scan your projects for known vulnerabilities:

```bash
# Scan current directory tree
./scripts/audit-all-projects.sh

# Scan specific directory
./scripts/audit-all-projects.sh ~/dev/projects
```

**Example output:**

```
==================================================================
Python Security Audit - Sat Feb 21 2026
==================================================================
Scanning directory: ~/dev/projects

  ✅ my-django-app: No vulnerabilities found (via requirements.txt)
  ✅ flask-api: No vulnerabilities found (via requirements.txt)
  ⚠️  ml-pipeline: 3 vulnerabilities found (via requirements.txt)
      Name      Version  ID             Fix Versions
      --------  -------  -------------- ------------
      urllib3   1.25.8   PYSEC-2021-108 1.26.5
      requests  2.25.0   CVE-2023-32681 2.31.0

==================================================================
SUMMARY
==================================================================
  Total projects scanned: 15
  Clean projects:         12 ✅
  Vulnerable projects:    3 ⚠️
  Total vulnerabilities:  5

  🔧 Fix script: scripts/fix-scripts/fix-vulnerabilities-2026-02-21_14-30-00.sh
```

**Run the fix script:**

```bash
# Safe fixes only (recommended first)
./scripts/fix-scripts/fix-vulnerabilities-2026-02-21_14-30-00.sh

# Including breaking changes
./scripts/fix-scripts/fix-vulnerabilities-2026-02-21_14-30-00.sh --force
```

### 3. Source-Level Threat Scanning

Scan project source files and installed dependencies for active malware patterns:

```bash
# Scan current directory tree
./scripts/scan-source-threats.sh

# Scan specific directory
./scripts/scan-source-threats.sh ~/dev/projects

# Deep mode: scan ALL .py files in site-packages (slower, more thorough)
./scripts/scan-source-threats.sh ~/dev/projects --deep

# Skip PyPI metadata checks (offline mode)
./scripts/scan-source-threats.sh ~/dev/projects --skip-metadata
```

**Example output:**

```
==================================================================
  Source-Level Threat Scanner — Mon Mar 24 2026
==================================================================
  Scanning directory: ~/dev/projects
  Mode: Default (high-risk files + eval/exec pre-pass)
  Checks: B901 (Unicode obfuscation), B902 (eval/exec chains), B903 (blockchain C2)

  Bandit Glassworm Checks

  +  my-django-app: No threat indicators found
  +  flask-api: No threat indicators found
  !! ml-pipeline (project source): 3 threat indicators
      [HIGH] B902 ~/dev/projects/ml-pipeline/app.py:42
             eval() called with deobfuscation pattern 'b64decode' in argument.
      [HIGH] B901 ~/dev/projects/ml-pipeline/utils.py:17
             String contains 12 Unicode variation selector characters.
      [MEDIUM] B903 ~/dev/projects/ml-pipeline/config.py:8
             Blockchain RPC endpoint detected: 'solana-mainnet' found in string literal.

  Persistence Lock Scan (init.json)

  !! SUSPICIOUS: ~/dev/projects/ml-pipeline/init.json
      Small JSON file with timestamp field — matches Glassworm persistence lock pattern

  Malicious .pth File Scan

  +  No malicious .pth files found

  Persistence Backdoor Scan

  +  No persistence backdoors found

==================================================================
  SUMMARY
==================================================================
  Projects scanned:       3
  Projects with threats:  1
  Total threat findings:  3
  Persistence locks:      1
  Malicious .pth files:   0
  Persistence backdoors:  0
```

Default mode scans high-risk files only (`setup.py`, `__init__.py`, `__main__.py`, `app.py`, plus any file containing `eval`/`exec`). Use `--deep` for a full scan of every `.py` in site-packages.

The scanner also checks for:

- **Malicious `.pth` files** in site-packages and pip/uv caches — `.pth` files execute on every Python startup with no import needed. This was the attack vector for the litellm 1.82.7/1.82.8 compromise (March 2026). Files with network/credential/exfiltration patterns are flagged HIGH; files with `exec()`/`eval()` are flagged MEDIUM for manual review.
- **Persistence backdoors** — checks for known malware persistence locations (`~/.config/sysmon/sysmon.py`, systemd services) and scans for exfiltration domain indicators in source code.
- **`init.json` persistence locks** — Glassworm-style persistence files with timestamp fields.

The scanner also runs PyPI metadata checks automatically (use `--skip-metadata` to disable). You can also run the metadata checker standalone:

```bash
# Check packages in a requirements file
./scripts/check-pypi-metadata.py -r requirements.txt

# Check packages in current environment
./scripts/check-pypi-metadata.py

# Check packages in a virtualenv
./scripts/check-pypi-metadata.py --path .venv/lib/python3.12/site-packages

# JSON output for CI/tooling
./scripts/check-pypi-metadata.py -r requirements.txt --json
```

### 4. Harden Projects (Portable Protection)

The setup script configures your *machine* (`pip.conf`), but those settings don't travel with your repos. `harden-projects.sh` fixes this by adding project-level security configuration:

```bash
# Harden all projects in a directory
./scripts/harden-projects.sh ~/dev/projects
```

This adds to each project's `pyproject.toml`:

```toml
[tool.pip-audit]
strict = true

[tool.bandit]
exclude_dirs = ["tests", "test", ".venv", "venv"]
severity = "medium"
```

The script also checks for:
- Unpinned dependencies in `requirements.txt` (should use `==` for exact versions)
- Missing or uncommitted lockfiles (`poetry.lock`, `Pipfile.lock`)
- Missing virtual environments
- Dangerous overrides (`--trusted-host`, non-HTTPS `--index-url` in requirements files) — fixable with `--fix-overrides`
- Security files being gitignored (which would prevent hardening from traveling with the repo)

**Commit the `pyproject.toml` changes** — `pip-audit --strict` and `bandit` will use these settings on *any* machine.

### 5. Daily Usage

All tools work standalone after setup:

```bash
pip-audit                                # Quick scan of current environment
pip-audit -r requirements.txt            # Scan a requirements file
pip-audit --fix                          # Auto-fix vulnerable packages
pip-audit --require-hashes -r requirements.txt  # Scan with hash verification
bandit -r src/                           # Static analysis of your code
bandit -t B901,B902,B903 -r src/         # Run just the Glassworm checks
./scripts/scan-source-threats.sh ~/dev/projects  # Full threat scan
./scripts/check-pypi-metadata.py -r requirements.txt  # Supply chain metadata
```

To check that protection is still active at any time:

```bash
./scripts/verify-security.sh
```

## ⚙️ CI/CD Integration

### GitHub Actions

```yaml
name: Security Audit
on: [push, pull_request]

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'
      - run: pip install pip-audit
      - run: pip-audit -r requirements.txt

  threat-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'
      - name: Install bandit + glassworm plugin
        run: |
          pip install bandit
          pip install ./plugins/bandit-glassworm
      - name: Run Glassworm checks
        run: bandit -t B901,B902,B903 -r src/
      - name: PyPI metadata checks
        run: python3 ./scripts/check-pypi-metadata.py -r requirements.txt
```

### Pre-commit Hook

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/pypa/pip-audit
    rev: v2.7.3
    hooks:
      - id: pip-audit
        args: ["-r", "requirements.txt"]
```
