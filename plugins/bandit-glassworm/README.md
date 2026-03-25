# bandit-glassworm

Custom [Bandit](https://github.com/PyCQA/bandit) plugin that detects supply chain malware patterns in Python source code.

Named after the Glassworm malware campaign which used invisible Unicode variation selector characters to hide payloads inside strings in PyPI packages. The plugin extends bandit with three additional checks targeting this class of attack.

## Checks

| ID | Name | What it detects |
|---|---|---|
| B901 | Unicode obfuscation | Invisible variation selector characters packed into strings — the technique Glassworm used to hide executable payloads in plain sight |
| B902 | Eval/exec chains | `eval()`/`exec()` called with decode, decompress, base64, or marshal arguments — the standard pattern for executing obfuscated payloads in memory |
| B903 | Blockchain C2 | Hardcoded wallet addresses and RPC endpoints (Ethereum, Solana, etc.) in non-blockchain packages — used as unblockable dead-drop C2 channels |

## Installation

Requires [bandit](https://github.com/PyCQA/bandit) >= 1.7.0.

```bash
pip install bandit
pip install ./plugins/bandit-glassworm
```

Or from the repo root:

```bash
pip install ./plugins/bandit-glassworm
```

## Usage

```bash
# Run just the Glassworm checks
bandit -t B901,B902,B903 -r src/

# Run alongside all other bandit checks
bandit -r src/

# Run against installed dependencies
bandit -t B901,B902,B903 -r .venv/lib/python3.12/site-packages/
```

The checks are also used by `scan-source-threats.sh` which adds .pth file scanning, persistence backdoor detection, and PyPI metadata checks on top.

## How it works

The plugin registers three checks via bandit's entry point system (`bandit.plugins`). Each check runs as part of bandit's AST visitor:

- **B901** walks string literals and counts Unicode variation selector codepoints (U+FE00–U+FE0F, U+E0100–U+E01EF). Legitimate code rarely contains these; Glassworm packed executable payloads into them.
- **B902** looks for `eval()`/`exec()` calls where the argument contains deobfuscation functions (`b64decode`, `decompress`, `loads`, `marshal`). Flags the decode-then-execute pattern used by in-memory malware.
- **B903** scans string literals for Ethereum/Solana/Tron wallet address patterns and blockchain RPC endpoint hostnames. Flags potential dead-drop C2 in packages that aren't blockchain-related.

