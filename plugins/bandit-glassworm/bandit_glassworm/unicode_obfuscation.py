"""B901: Detect Unicode variation selectors in string literals.

Glassworm and similar malware hide payloads using Unicode variation selector
characters (U+FE00-U+FE0F, U+E0100-U+E01EF) that are invisible in most
editors and code review tools. A small loader then decodes and eval()s
the hidden data.

This check follows the same pattern as bandit's built-in B613 (Trojansource)
which detects Unicode bidirectional control characters.
"""

import bandit
from bandit.core import issue as b_issue
from bandit.core import test_properties as test


# Unicode variation selector ranges
# VS1-VS16: U+FE00 through U+FE0F
# VS17-VS256: U+E0100 through U+E01EF
_VS_RANGE_1 = range(0xFE00, 0xFE0F + 1)
_VS_RANGE_2 = range(0xE0100, 0xE01EF + 1)

# Threshold: a single variation selector in a string could be legitimate
# emoji handling (e.g. U+FE0F after an emoji). Multiple packed together
# are the malware pattern.
_SINGLE_VS_THRESHOLD = 3


def _count_variation_selectors(s):
    """Count variation selector characters in a string."""
    count = 0
    for ch in s:
        cp = ord(ch)
        if cp in _VS_RANGE_1 or cp in _VS_RANGE_2:
            count += 1
    return count


def _has_consecutive_variation_selectors(s):
    """Check if variation selectors appear consecutively (data packing pattern)."""
    prev_was_vs = False
    for ch in s:
        cp = ord(ch)
        is_vs = cp in _VS_RANGE_1 or cp in _VS_RANGE_2
        if is_vs and prev_was_vs:
            return True
        prev_was_vs = is_vs
    return False


@test.checks("Str")
@test.test_id("B901")
def detect_unicode_variation_selectors(context):
    """B901: Detect Unicode variation selectors used for payload obfuscation.

    Glassworm-style malware packs executable payloads into strings using
    Unicode variation selector characters that are invisible in editors.
    This check flags strings containing suspicious concentrations of these
    characters.

    Legitimate uses (single emoji variation selectors like U+FE0F after
    an emoji codepoint) are excluded by requiring either multiple selectors
    or consecutive selectors (the data-packing pattern).
    """
    val = context.string_val
    if not val:
        return None

    vs_count = _count_variation_selectors(val)
    if vs_count == 0:
        return None

    # High concentration: many variation selectors packed into a string
    if vs_count >= _SINGLE_VS_THRESHOLD:
        return b_issue.Issue(
            severity=bandit.HIGH,
            confidence=bandit.HIGH,
            text=(
                f"String contains {vs_count} Unicode variation selector "
                f"characters (U+FE00-FE0F / U+E0100-E01EF). This matches "
                f"Glassworm-style payload obfuscation where invisible "
                f"characters encode executable data."
            ),
            cwe=b_issue.Cwe.IMPROPER_INPUT_VALIDATION,
        )

    # Lower count but consecutive selectors — still suspicious (data packing)
    if _has_consecutive_variation_selectors(val):
        return b_issue.Issue(
            severity=bandit.MEDIUM,
            confidence=bandit.MEDIUM,
            text=(
                f"String contains {vs_count} consecutive Unicode variation "
                f"selectors. Consecutive selectors are characteristic of "
                f"data-packing obfuscation, not normal text rendering."
            ),
            cwe=b_issue.Cwe.IMPROPER_INPUT_VALIDATION,
        )

    return None
