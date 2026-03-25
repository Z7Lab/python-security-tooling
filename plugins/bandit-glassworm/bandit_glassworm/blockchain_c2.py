"""B903: Detect hardcoded blockchain wallet addresses and RPC endpoints.

Glassworm uses blockchain transactions as an immutable, anonymous, unblockable
C2 channel. The malware reads attacker wallet transactions to retrieve C2
server URLs. This technique works on any permissionless blockchain.

This check flags hardcoded wallet addresses and RPC endpoint URLs in Python
source code. It is context-aware: packages whose name indicates a legitimate
blockchain library (web3, solana-py, ethers, etc.) are excluded.
"""

import os
import re

import bandit  # noqa: E402
from bandit.core import issue as b_issue
from bandit.core import test_properties as test


# Wallet address patterns
# Solana: Base58, 32-44 characters (no 0, O, I, l)
_SOLANA_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")

# Ethereum (and L2s, BSC): 0x + 40 hex chars
_ETH_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")

# Bitcoin: legacy (1...), P2SH (3...), bech32 (bc1...)
_BTC_LEGACY_RE = re.compile(r"^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$")
_BTC_BECH32_RE = re.compile(r"^bc1[a-zA-HJ-NP-Z0-9]{25,62}$")

# Tron: T + 33 base58 chars
_TRON_RE = re.compile(r"^T[1-9A-HJ-NP-Za-km-z]{33}$")

# Known RPC endpoint patterns
_RPC_PATTERNS = [
    "solana-mainnet",
    "mainnet.infura.io",
    "bsc-dataseed",
    "api.trongrid.io",
    "mainnet.helius-rpc.com",
    "rpc.ankr.com",
    "api.mainnet-beta.solana.com",
    "eth-mainnet.g.alchemy.com",
    "polygon-rpc.com",
    "arb1.arbitrum.io",
    "mainnet.optimism.io",
    "cloudflare-eth.com",
]

# Package names that are legitimate blockchain libraries.
# If the file being scanned is inside one of these packages,
# skip the check entirely.
_BLOCKCHAIN_PACKAGES = {
    "web3", "solana", "solders", "solathon", "anchorpy",
    "eth_utils", "eth_account", "eth_abi", "eth_keys", "eth_typing",
    "ethers", "brownie", "ape", "vyper", "py_ecc",
    "bitcoin", "bitcoinlib", "bit", "pycoin",
    "tronpy", "tronapi",
    "cosmpy", "terra_sdk",
    "algosdk", "pyteal",
    "substrate", "polkadot",
    "cardano",
    "blockchain",
    "ccxt",  # crypto exchange library
    "hexbytes", "rlp",
}


def _is_blockchain_package(filename):
    """Check if the file belongs to a known blockchain package."""
    parts = os.path.normpath(filename).split(os.sep)
    for part in parts:
        # Strip version suffixes like "web3-6.0.0.dist-info"
        pkg_name = part.split("-")[0].replace(".", "_").lower()
        if pkg_name in _BLOCKCHAIN_PACKAGES:
            return True
    # Also check the immediate parent directory (package name)
    if len(parts) >= 2:
        parent = parts[-2].split("-")[0].replace(".", "_").lower()
        if parent in _BLOCKCHAIN_PACKAGES:
            return True
    return False


def _match_wallet(val):
    """Check if a string matches a known wallet address pattern.
    Returns (chain_name, pattern_description) or None.
    """
    # Quick length check to avoid regex on obviously wrong strings
    if len(val) < 25 or len(val) > 62:
        return None

    # Skip strings with spaces, newlines, or common non-address chars
    if " " in val or "\n" in val or "/" in val or ":" in val:
        return None

    if _ETH_RE.match(val):
        return ("Ethereum/BSC/L2", "0x-prefixed 40-char hex address")

    if _BTC_BECH32_RE.match(val):
        return ("Bitcoin", "bech32 address (bc1...)")

    if _BTC_LEGACY_RE.match(val):
        # Additional check: Bitcoin legacy addresses are 25-34 chars of
        # base58. Many short base58 strings are NOT addresses (e.g. short
        # hashes, identifiers). Require minimum 26 chars.
        if len(val) >= 26:
            return ("Bitcoin", "legacy/P2SH address")

    if _TRON_RE.match(val):
        return ("Tron", "T-prefixed 34-char address")

    if _SOLANA_RE.match(val):
        # Solana addresses are 32-44 chars of base58. Many innocent strings
        # match this pattern (short identifiers, hashes, etc.). Require
        # minimum 40 chars to reduce false positives — real Solana addresses
        # are typically 43-44 chars.
        if len(val) >= 40:
            return ("Solana", "base58 32-44 char address")

    return None


def _match_rpc_endpoint(val):
    """Check if a string contains a known blockchain RPC endpoint."""
    val_lower = val.lower()
    for pattern in _RPC_PATTERNS:
        if pattern in val_lower:
            return pattern
    return None


@test.checks("Str")
@test.test_id("B903")
def detect_blockchain_c2_indicators(context):
    """B903: Detect hardcoded blockchain wallet addresses and RPC endpoints.

    Flags string literals matching wallet address patterns (Solana, Ethereum,
    Bitcoin, Tron) and known blockchain RPC endpoint URLs. Legitimate
    blockchain packages are excluded by checking the file path.
    """
    val = context.string_val
    if not val or len(val) < 10:
        return None

    # Skip if this file is part of a known blockchain package
    filename = context.filename or ""
    if _is_blockchain_package(filename):
        return None

    # Check for RPC endpoints
    rpc_match = _match_rpc_endpoint(val)
    if rpc_match:
        return b_issue.Issue(
            severity=bandit.HIGH,
            confidence=bandit.HIGH,
            text=(
                f"Blockchain RPC endpoint detected: '{rpc_match}' found in "
                f"string literal. Non-blockchain packages should not contain "
                f"blockchain RPC URLs. This is a potential C2 indicator "
                f"(Glassworm dead-drop pattern)."
            ),
            cwe=b_issue.Cwe.IMPROPER_INPUT_VALIDATION,
        )

    # Check for wallet addresses
    wallet_match = _match_wallet(val)
    if wallet_match:
        chain, description = wallet_match
        return b_issue.Issue(
            severity=bandit.MEDIUM,
            confidence=bandit.MEDIUM,
            text=(
                f"Potential {chain} wallet address detected ({description}). "
                f"Hardcoded wallet addresses in non-blockchain packages may "
                f"indicate C2 communication via blockchain transactions "
                f"(Glassworm dead-drop pattern)."
            ),
            cwe=b_issue.Cwe.IMPROPER_INPUT_VALIDATION,
        )

    return None
