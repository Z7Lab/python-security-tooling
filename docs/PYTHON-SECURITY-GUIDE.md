# Python Security Guide

Complete guide for securing your Python dependency supply chain — covering known CVE scanning, source-level malware detection, and configuration hardening.

## Table of Contents

- [Threat Landscape](#threat-landscape)
- [Tool Setup](#tool-setup)
- [Vulnerability Scanning Workflow](#vulnerability-scanning-workflow)
- [Source-Level Threat Detection](#source-level-threat-detection)
- [Hardening Your Projects](#hardening-your-projects)
- [When pip-audit Can't Fix a Vulnerability](#when-pip-audit-cant-fix-a-vulnerability)
- [CI/CD Integration](#cicd-integration)
- [Troubleshooting](#troubleshooting)

---

## Threat Landscape

Python packages face the same supply chain attacks as npm:

**Typosquatting** — Malicious packages with names similar to popular ones (e.g., `reqeusts` instead of `requests`). Always double-check package names before installing.

**Dependency Confusion** — Attackers publish public packages with the same name as your private/internal packages. Mitigate by configuring pip to use only your trusted index.

**Known CVEs in Transitive Dependencies** — Your direct dependencies pull in other packages that may have vulnerabilities. pip-audit catches these.

**Malicious Code in setup.py** — Unlike npm's lifecycle scripts, Python's `setup.py` can execute arbitrary code during `pip install`. While less commonly exploited, it's a real vector. Using wheels (`.whl`) instead of source distributions avoids this.

**Compromised Maintainer Accounts** — If a maintainer's PyPI account is compromised, any package they own could be poisoned. Enable 2FA on your own PyPI account and prefer packages from well-known organizations.

**Unicode Obfuscation (Glassworm)** — A newer class of attack where malicious payloads are packed into strings using Unicode variation selector characters (U+FE00-U+FE0F, U+E0100-U+E01EF). These characters are invisible in most editors, code review tools, and GitHub diffs. A small loader decodes and `eval()`s the hidden data entirely in memory. Known targets include `setup.py`, `__init__.py`, `__main__.py`, and `app.py`.

**Blockchain C2 (Dead Drop)** — Glassworm and similar malware use blockchain transactions as an unblockable, anonymous C2 channel. The attacker publishes C2 server URLs into blockchain transactions once; every infected machine reads the same transaction. The blockchain is immutable (can't be taken down), anonymous (no WHOIS), and looks like legitimate traffic (can't be blocked without breaking real software). This technique works on any permissionless chain — Solana, Ethereum, Bitcoin, Tron, and others.

**In-Memory Execution via eval/exec** — Rather than dropping files to disk (which antivirus can detect), malware decodes payloads and executes them via `eval()` or `exec()` entirely in memory. The decode-then-execute chain is a strong signal: `eval(base64.b64decode(...))`, `exec("".join(chr(x) for x in data))`, `eval(zlib.decompress(...))`.

**Malicious `.pth` Files** — Python automatically processes `.pth` files in `site-packages` on every interpreter startup. Lines starting with `import` are executed as code — no explicit import of the package is needed. The litellm 1.82.7/1.82.8 attack (March 2026) used a `.pth` file (`litellm_init.pth`) to run a credential stealer on every Python process. Some legitimate packages also use `.pth` files with `exec()`, which is why all `.pth` files with code execution should be reviewed — you cannot assume any are safe based on package name alone. Red flags: `base64`, `subprocess`, encoded blobs, network calls. Cached `.pth` files in pip/uv caches can reinfect after uninstall.

**Persistence Backdoors** — Supply chain malware often drops persistent backdoors that survive package uninstallation. The litellm attack installed `~/.config/sysmon/sysmon.py` with a systemd user service to maintain access. These persist even after the compromised package is removed — uninstalling is not enough if the malware already ran.

---

## Tool Setup

### pip-audit (Primary — Required)

```bash
pip install pip-audit
```

**What it does:** Scans your installed packages or requirements files against the [Python Advisory Database](https://github.com/pypa/advisory-database) (maintained by PyPA) for known vulnerabilities.

**Key commands:**

```bash
# Scan current environment
pip-audit

# Scan a requirements file
pip-audit -r requirements.txt

# Scan with hash verification (most secure for CI)
pip-audit --require-hashes -r requirements.txt

# Auto-fix: upgrade vulnerable packages
pip-audit --fix

# JSON output for tooling/CI
pip-audit -f json

# Scan a specific virtualenv path
pip-audit --path /path/to/venv/lib/python3.12/site-packages
```

### safety (Optional — Additional Coverage)

```bash
pip install safety
```

**What it does:** Scans dependencies against PyUp's Safety DB. Free tier available; paid plans cover ~3x more vulnerabilities. Useful as a second opinion alongside pip-audit.

```bash
# Scan current environment
safety check

# Scan a requirements file
safety check -r requirements.txt

# JSON output
safety check --output json
```

### bandit (Optional — Code Analysis)

```bash
pip install bandit
```

**What it does:** Static analysis of YOUR code (not dependencies) for common security issues like hardcoded passwords, SQL injection, use of `eval()`, insecure hash functions, etc.

```bash
# Scan your source directory
bandit -r src/

# Scan with specific severity threshold
bandit -r src/ -ll   # medium+ severity only

# JSON output
bandit -r src/ -f json
```

### check-pypi-metadata.py (Supply Chain Metadata Checks)

No installation needed — uses only Python stdlib.

**What it does:** Cross-references installed packages against PyPI metadata to detect supply chain risk indicators: typosquatting, recently published versions, missing source repositories, low release counts, and missing maintainer information.

```bash
# Check packages from a requirements file
./scripts/check-pypi-metadata.py -r requirements.txt

# Check packages in current environment
./scripts/check-pypi-metadata.py

# Check packages in a virtualenv
./scripts/check-pypi-metadata.py --path .venv/lib/python3.12/site-packages

# JSON output for CI/tooling
./scripts/check-pypi-metadata.py -r requirements.txt --json
```

**Severity levels:**
- **HIGH** — Typosquatting (name similar to popular package), or installed package not found on PyPI (may have been pulled due to compromise — e.g., litellm March 2026)
- **MEDIUM** — Recently published version (< 7 days), or unversioned package not found on PyPI
- **LOW** — Missing source repository URL, fewer than 3 releases, no maintainer info

The scanner runs these checks automatically as part of `scan-source-threats.sh`. Use `--skip-metadata` to disable if offline.

### bandit-glassworm (Glassworm Threat Detection)

```bash
pip install ./plugins/bandit-glassworm
```

**What it does:** A bandit plugin that adds three checks targeting Glassworm-style supply chain attacks. Works on both your project source code and installed dependency source files.

| Check | ID | What it detects |
|---|---|---|
| Unicode obfuscation | B901 | Invisible variation selectors packed into strings — the payload hiding technique |
| Suspicious eval/exec | B902 | `eval()`/`exec()` with decode/decompress/base64/marshal arguments — the execution stage |
| Blockchain C2 | B903 | Hardcoded wallet addresses (Solana/ETH/BTC/Tron) and RPC endpoint URLs — the C2 channel |

```bash
# Run just the Glassworm checks on your code
bandit -t B901,B902,B903 -r src/

# Run them against installed dependencies
bandit -t B901,B902,B903 -r .venv/lib/python3.12/site-packages/

# Use the scanner script (handles project discovery, site-packages, init.json)
./scripts/scan-source-threats.sh ~/dev/projects

# Deep mode — scan every .py in site-packages
./scripts/scan-source-threats.sh ~/dev/projects --deep
```

**False positive controls:**
- B901 requires 3+ variation selectors or consecutive selectors (a single emoji presentation selector like U+FE0F after a heart emoji is fine)
- B902 only fires when the eval/exec argument involves deobfuscation patterns — `eval("2+2")` is not flagged
- B903 skips files inside known blockchain packages (web3, solana-py, ethers, ccxt, etc.)

---

## Vulnerability Scanning Workflow

### Quick Scan (Daily Development)

```bash
pip-audit
```

### Full Project Scan

```bash
# 1. Scan dependencies
pip-audit -r requirements.txt

# 2. Scan your code
bandit -r src/

# 3. Cross-reference with safety
safety check -r requirements.txt
```

### Multi-Project Scan

```bash
./scripts/audit-all-projects.sh ~/dev/projects
```

This will:
1. Find all Python projects (by looking for `requirements.txt`, `pyproject.toml`, etc.)
2. Run pip-audit on each
3. Generate a timestamped log
4. Create an auto-fix script for vulnerable projects

---

## Source-Level Threat Detection

CVE scanning (pip-audit/safety) only catches *known* vulnerabilities with published advisories. It will not catch:
- A newly compromised package with obfuscated malware
- A typosquatting package with no CVE yet
- Blockchain-based C2 that doesn't trigger any advisory

The `scan-source-threats.sh` script and `bandit-glassworm` plugin fill this gap by scanning actual source code for malware patterns.

### How the Scanner Works

```bash
./scripts/scan-source-threats.sh ~/dev/projects
```

1. **Project discovery** — finds Python projects by marker files (`requirements.txt`, `pyproject.toml`, etc.) up to 4 levels deep
2. **Source scan** — runs bandit B901/B902/B903 checks against project source files
3. **Dependency scan** — locates each project's virtualenv `site-packages` and scans installed package source
4. **Persistence lock scan** — searches for `init.json` files matching the Glassworm persistence lock pattern (small JSON with timestamp field)
5. **Malicious `.pth` file scan** — checks all `.pth` files in site-packages and pip/uv caches for code execution patterns. HIGH for network/credential patterns, MEDIUM for any `exec()`/`eval()` usage
6. **Persistence backdoor scan** — checks for known malware persistence locations (`~/.config/sysmon/`, systemd services) and exfiltration domain indicators in source code
7. **PyPI metadata checks** — cross-references dependencies against PyPI for typosquatting, pulled packages, recent releases, missing repos (use `--skip-metadata` to disable)

### Default vs. Deep Mode

**Default mode** scans only high-risk files in site-packages:
- `setup.py`, `__init__.py`, `__main__.py`, `app.py` (known Glassworm targets)
- Any `.py` file containing `eval` or `exec` (grep pre-pass)

**Deep mode** (`--deep`) scans every `.py` file in site-packages. Slower but more thorough — use for periodic audits rather than daily development.

### Understanding the Checks

**B901 — Unicode Variation Selectors:** Glassworm packs payloads into strings using variation selector characters that are invisible in most editors. The check uses two severity levels:
- **HIGH** — 3+ variation selectors in a single string (data packing pattern)
- **MEDIUM** — Fewer selectors but consecutive (still suspicious, not normal text)

A single variation selector after an emoji codepoint (legitimate text presentation) is not flagged.

**B902 — Suspicious eval/exec Chains:** Flags `eval()`/`exec()` calls where the argument involves deobfuscation operations:
- `base64.b64decode()`, `.decode()`, `codecs.decode()`
- `chr()`, `ord()`, `bytes()`, `bytearray()`
- `zlib.decompress()`, `marshal.loads()`, `pickle.loads()`
- `"".join(chr(x) for x in data)` — the chr-mapping pattern
- Suspiciously named variables: `decoded`, `payload`, `shellcode`, etc.

Plain `eval("2+2")` and `exec("x = 1")` are **not** flagged — only the decode-then-execute pattern.

**B903 — Blockchain C2 Indicators:** Detects hardcoded wallet addresses and RPC endpoint URLs:
- **Wallet patterns:** Solana (base58, 40+ chars), Ethereum/BSC/L2 (`0x` + 40 hex), Bitcoin (legacy/bech32), Tron (`T` + 33 chars)
- **RPC endpoints:** `solana-mainnet`, `mainnet.infura.io`, `bsc-dataseed`, `api.trongrid.io`, and others
- **Context-aware:** Files inside known blockchain packages (web3, solana-py, ethers, ccxt, etc.) are automatically excluded

---

## Hardening Your Projects

### 1. Pin All Dependencies

Never use unpinned or loosely pinned versions in production:

```
# BAD — allows any version
requests
flask>=2.0

# GOOD — exact versions
requests==2.31.0
flask==3.0.2
```

Generate pinned requirements:

```bash
pip freeze > requirements.txt
```

### 2. Use Hash Checking

The gold standard for supply chain security. Ensures the exact bytes you audited are what get installed:

```
# requirements.txt with hashes
requests==2.31.0 \
    --hash=sha256:942c5a758f98d790eaed1a29cb6eefc7f0eaa9b51e2eb9e3d6f7a0b11ec2f9a4
```

Generate hashed requirements:

```bash
pip-compile --generate-hashes requirements.in
# (requires pip-tools: pip install pip-tools)
```

Install with hash verification:

```bash
pip install --require-hashes -r requirements.txt
```

### 3. Use Only Trusted Package Indices

In your `pip.conf` (set up by our setup script):

```ini
[global]
index-url = https://pypi.org/simple/
```

For organizations with private packages, use `--extra-index-url` carefully — each extra index is a dependency confusion vector.

### 4. Prefer Wheels Over Source Distributions

Wheels (`.whl`) are pre-built and do NOT execute `setup.py` during install:

```bash
pip install --only-binary :all: -r requirements.txt
```

### 5. Use Virtual Environments

Always isolate project dependencies:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

---

## When pip-audit Can't Fix a Vulnerability

Sometimes `pip-audit --fix` can't auto-resolve because:

1. **No patched version exists yet** — The vulnerability is known but the maintainer hasn't released a fix
2. **Version constraints conflict** — Another package requires the vulnerable version
3. **It's a transitive dependency** — A dependency-of-a-dependency is vulnerable

### Solutions

**Override a transitive dependency:**

Add the fixed version directly to your `requirements.txt`:

```
# Your direct dependency
some-package==1.2.3

# Override the vulnerable transitive dependency
vulnerable-sub-package==2.0.1  # fixes CVE-2024-XXXXX
```

**Use pip-compile for conflict resolution:**

```bash
pip install pip-tools
pip-compile requirements.in   # resolves conflicts automatically
```

**Fork and patch (last resort):**

If the upstream maintainer is unresponsive, fork the vulnerable package, apply the fix, and install from your fork:

```
git+https://github.com/yourname/vulnerable-package@security-fix#egg=vulnerable-package
```

**Accept the risk (with documentation):**

If the vulnerability doesn't apply to your use case (e.g., it's a server-side vuln and you use the package client-side only), document the decision:

```
# requirements.txt
# SECURITY: CVE-2024-XXXXX in foo==1.2.3 accepted — not exploitable in our usage
# Reviewed by: yourname, 2026-02-21
foo==1.2.3
```

---

## CI/CD Integration

### GitHub Actions

```yaml
name: Security
on: [push, pull_request]

jobs:
  dependency-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'

      - name: Install dependencies
        run: pip install -r requirements.txt

      - name: Run pip-audit
        run: |
          pip install pip-audit
          pip-audit -r requirements.txt

  code-security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'

      - name: Run bandit
        run: |
          pip install bandit
          bandit -r src/ -ll

  threat-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'

      - name: Install dependencies
        run: pip install -r requirements.txt

      - name: Install bandit + glassworm plugin
        run: |
          pip install bandit
          pip install ./plugins/bandit-glassworm

      - name: Glassworm checks on source code
        run: bandit -t B901,B902,B903 -r src/

      - name: Glassworm checks on installed dependencies
        run: bandit -t B901,B902,B903 -r .venv/lib/python*/site-packages/ || true
      - name: PyPI metadata checks
        run: python3 ./scripts/check-pypi-metadata.py -r requirements.txt
```

### GitLab CI

```yaml
security-audit:
  image: python:3.12
  script:
    - pip install pip-audit
    - pip-audit -r requirements.txt
  allow_failure: false

threat-scan:
  image: python:3.12
  script:
    - pip install -r requirements.txt
    - pip install bandit ./plugins/bandit-glassworm
    - bandit -t B901,B902,B903 -r src/
  allow_failure: false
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

  - repo: https://github.com/PyCQA/bandit
    rev: 1.7.7
    hooks:
      - id: bandit
        args: ["-r", "src/", "-ll"]
```

---

## Troubleshooting

### "pip-audit can't resolve dependencies"

This often happens with complex or conflicting version constraints. Try:

```bash
# Skip dependency resolution (requires fully pinned requirements)
pip-audit --no-deps -r requirements.txt
```

### "safety requires authentication"

Safety's free tier is limited. For full coverage, either:
- Check the [safety GitHub repo](https://github.com/pyupio/safety) for current options
- Or just rely on pip-audit (which is fully free and open-source)

### "Vulnerability in a package I don't directly use"

This is a transitive dependency. See the section [When pip-audit Can't Fix a Vulnerability](#when-pip-audit-cant-fix-a-vulnerability) above.

### "False positive — this CVE doesn't apply to my usage"

pip-audit doesn't do reachability analysis — it flags all known CVEs for a package version. If you've confirmed a CVE doesn't apply, you can suppress it:

```bash
# Exclude specific vulnerabilities
pip-audit --ignore-vuln PYSEC-2024-12345 -r requirements.txt
```

### macOS: "pip-audit not found after install"

Make sure pip's script directory is in your PATH:

```bash
echo 'export PATH="$HOME/Library/Python/3.12/bin:$PATH"' >> ~/.zshrc
source ~/.zshrc
```

### "B903 false positive on a legitimate blockchain project"

B903 skips files inside known blockchain packages (web3, solana-py, ethers, ccxt, etc.). If your legitimate blockchain code is triggering B903, you have two options:

```bash
# Suppress per-line
wallet = "0x742d35Cc..."  # nosec B903

# Exclude specific checks when running bandit
bandit -s B903 -r src/
```

### "bandit-glassworm checks not running"

Verify the plugin is installed and registered:

```bash
# Check import works
python3 -c "import bandit_glassworm"

# Check entry points are registered
python3 -c "
from stevedore import ExtensionManager
mgr = ExtensionManager(namespace='bandit.plugins', invoke_on_load=False)
for ext in mgr:
    if 'glassworm' in ext.entry_point.value:
        print(ext.name, ext.entry_point)
"
```

If the plugin doesn't appear, reinstall it:

```bash
pip install ./plugins/bandit-glassworm
```

### "scan-source-threats.sh is slow"

Default mode should be fast — it only scans high-risk files and uses a grep pre-pass. If you're running `--deep` mode, it scans every `.py` in site-packages which can be thousands of files. For routine development, stick with default mode and save `--deep` for periodic audits.
