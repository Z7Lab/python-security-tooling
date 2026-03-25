"""B902: Detect suspicious eval()/exec() chains with deobfuscation patterns.

Glassworm decodes hidden payloads and runs them through eval() entirely
in memory. This check flags eval()/exec() calls where the argument involves
deobfuscation operations — .decode(), chr(), ord(), bytes(), bytearray(),
codecs, base64, or string joining/mapping patterns.

This is more targeted than bandit's generic eval() warning (B307) — it
specifically detects the decode-then-execute pattern used by supply chain
malware.
"""

import ast

import bandit
from bandit.core import issue as b_issue
from bandit.core import test_properties as test


# Functions that trigger the check
_EXEC_FUNCTIONS = {"eval", "exec"}

# Method/function names that indicate deobfuscation when used as arguments
# to eval/exec
_DEOBFUSCATION_METHODS = {
    "decode",
    "decompress",
    "b64decode",
    "b16decode",
    "b32decode",
    "b85decode",
    "a85decode",
    "urlsafe_b64decode",
    "decodebytes",
    "decodestring",
    "unquote",
    "unquote_plus",
}

_DEOBFUSCATION_FUNCTIONS = {
    "chr",
    "ord",
    "bytes",
    "bytearray",
    "compile",
    "getattr",
    "__import__",
}

# Module-level calls that are suspicious inside eval/exec
_SUSPICIOUS_MODULE_CALLS = {
    "base64",
    "codecs",
    "zlib",
    "gzip",
    "bz2",
    "lzma",
    "marshal",
    "pickle",
    "struct",
}


def _get_call_name(node):
    """Extract the function name from a Call node."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _walk_for_suspicious_patterns(node):
    """Walk an AST subtree looking for deobfuscation patterns."""
    for child in ast.walk(node):
        if not isinstance(child, ast.Call):
            continue

        func = child.func

        # Direct call: chr(), bytes(), compile(), etc.
        if isinstance(func, ast.Name) and func.id in _DEOBFUSCATION_FUNCTIONS:
            return func.id

        # Method call: something.decode(), base64.b64decode(), etc.
        if isinstance(func, ast.Attribute):
            if func.attr in _DEOBFUSCATION_METHODS:
                return func.attr
            # Module.function pattern
            if isinstance(func.value, ast.Name) and func.value.id in _SUSPICIOUS_MODULE_CALLS:
                return f"{func.value.id}.{func.attr}"

    # Check for string join with map/list comprehension:
    # "".join(chr(x) for x in data) — common deobfuscation
    for child in ast.walk(node):
        if not isinstance(child, ast.Call):
            continue
        if isinstance(child.func, ast.Attribute) and child.func.attr == "join":
            # Check if the iterable contains chr/ord calls
            for arg in child.args:
                for sub in ast.walk(arg):
                    if isinstance(sub, ast.Call):
                        name = _get_call_name(sub.func)
                        if name in ("chr", "ord"):
                            return f"join+{name}"

    return None


@test.checks("Call")
@test.test_id("B902")
def detect_suspicious_eval_exec(context):
    """B902: Detect eval()/exec() with deobfuscation argument patterns.

    Flags eval() and exec() calls where the argument involves decoding,
    decompression, character conversion, or other patterns characteristic
    of malware payload execution. This is more specific than B307 (generic
    eval warning) and targets the Glassworm attack pattern.
    """
    node = context.node

    # Get the function being called
    call_name = _get_call_name(node.func)
    if call_name not in _EXEC_FUNCTIONS:
        return None

    # Must have at least one argument
    if not node.args:
        return None

    arg = node.args[0]

    # Check for deobfuscation patterns in the argument subtree
    pattern = _walk_for_suspicious_patterns(arg)
    if pattern:
        return b_issue.Issue(
            severity=bandit.HIGH,
            confidence=bandit.HIGH,
            text=(
                f"{call_name}() called with deobfuscation pattern "
                f"'{pattern}' in argument. This matches Glassworm-style "
                f"malware that decodes hidden payloads and executes them "
                f"in memory."
            ),
            cwe=b_issue.Cwe.OS_COMMAND_INJECTION,
        )

    # Check for eval/exec on a variable that was assigned from a decode chain.
    # This is a weaker signal — the argument is just a name, but we still
    # flag it at lower confidence if the name suggests obfuscation.
    if isinstance(arg, ast.Name):
        suspicious_names = {
            "payload", "decoded", "decrypted", "shellcode", "injected",
            "obfuscated", "hidden", "encoded_data", "decoded_data",
            "exec_code", "eval_code", "raw_code",
        }
        if arg.id.lower() in suspicious_names:
            return b_issue.Issue(
                severity=bandit.MEDIUM,
                confidence=bandit.MEDIUM,
                text=(
                    f"{call_name}() called with suspiciously named variable "
                    f"'{arg.id}'. Variable name suggests decoded/obfuscated "
                    f"content being executed dynamically."
                ),
                cwe=b_issue.Cwe.OS_COMMAND_INJECTION,
            )

    return None
