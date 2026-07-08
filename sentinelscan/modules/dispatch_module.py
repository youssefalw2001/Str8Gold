"""Dynamic dispatch detection — catches computed property access on contract objects.

Drainer kits evade static regex by constructing method names at runtime:

    const m = ['app','rove'].join('');
    contract[m](spender, amount);

    const fn = contract['set' + 'Approval' + 'ForAll'];
    fn.call(contract, operator, true);

    window['ether' + 'eum'].request({method: 'eth_sendTransaction', ...});

This module detects the *patterns* of dynamic dispatch that are characteristic
of evasion, independent of the final resolved method name. It focuses on:

1. String concatenation producing wallet-method fragments
2. Bracket-notation access with computed keys on contract/wallet objects
3. Array join patterns that reassemble method names
4. Variable-indirection patterns (assign method name to variable, call later)
5. apply/call/bind with computed first argument

The signal is not "this IS a drainer" but "this code is actively hiding what
wallet methods it calls" — which on a wallet-facing site is a severe red flag.
"""
from __future__ import annotations

import re
from typing import Any

from ..findings import Finding, FindingBucket, Severity


# --- Wallet/contract object identifiers ------------------------------------
# These are the objects that wallet-method calls typically target.
_WALLET_OBJECTS = re.compile(
    r"(?i)\b(?:"
    r"contract|token|nft|erc20|erc721|erc1155|"
    r"signer|provider|wallet|"
    r"window\.ethereum|window\.solana|window\.phantom|"
    r"ethereum|solana|phantom|"
    r"web3\.eth|ethers"
    r")\b"
)

# --- Sensitive method name fragments ---------------------------------------
# If these strings appear as the *result* of concatenation or array.join(),
# the code is assembling a wallet method name dynamically.
_SENSITIVE_FRAGMENTS = re.compile(
    r"(?i)(?:"
    r"approve|setApproval|ForAll|increaseAllowance|"
    r"permit|transferFrom|delegatecall|"
    r"eth_sign|signTypedData|signAllTransactions|"
    r"eth_sendTransaction|eth_requestAccounts|"
    r"signTransaction|signAndSend|signMessage|"
    r"createTransfer|closeAccount"
    r")"
)

# --- Detection patterns ----------------------------------------------------

# Pattern 1: String concatenation producing method fragments
# e.g., 'app' + 'rove', 'set' + 'Approval' + 'ForAll'
_STRING_CONCAT_METHOD = re.compile(
    r"['\"]([a-zA-Z]{2,12})['\"]\s*\+\s*['\"]([a-zA-Z]{2,16})['\"]"
    r"(?:\s*\+\s*['\"]([a-zA-Z]{2,16})['\"])?",
)

# Pattern 2: Array.join() producing method names
# e.g., ['app','rove'].join('')
_ARRAY_JOIN_METHOD = re.compile(
    r"\[\s*(?:['\"][a-zA-Z]{1,12}['\"]\s*,\s*){1,5}['\"][a-zA-Z]{1,12}['\"]\s*\]"
    r"\s*\.\s*join\s*\(\s*['\"]['\"]?\s*\)",
)

# Pattern 3: Bracket-notation with variable on wallet/contract object
# e.g., contract[methodVar](args), token[fn](spender, amount)
_BRACKET_DISPATCH = re.compile(
    r"(?:"
    r"(?:contract|token|nft|signer|wallet|provider|ethereum|solana|phantom)"
    r"(?:\.\w+)?"
    r")\s*\[\s*([a-zA-Z_$][\w$]*)\s*\]\s*\(",
    re.IGNORECASE,
)

# Pattern 4: .call() / .apply() / .bind() with computed target
# e.g., fn.call(contract, ...), method.apply(token, [...])
_CALL_APPLY_BIND = re.compile(
    r"([a-zA-Z_$][\w$]*)\s*\.\s*(?:call|apply|bind)\s*\(\s*"
    r"(?:contract|token|nft|signer|wallet|provider|this)",
    re.IGNORECASE,
)

# Pattern 5: Reflect.apply or Function.prototype usage
_REFLECT_DISPATCH = re.compile(
    r"(?:Reflect\.apply|Function\.prototype\.(?:call|apply)\.(?:call|apply))\s*\(",
)

# Pattern 6: Proxy construction around wallet/contract objects
_PROXY_WRAP = re.compile(
    r"new\s+Proxy\s*\(\s*(?:contract|token|wallet|ethereum|solana|provider|signer)",
    re.IGNORECASE,
)

# Pattern 7: eval/Function constructor with wallet method assembly
_EVAL_DISPATCH = re.compile(
    r"(?:eval|new\s+Function|setTimeout|setInterval)\s*\(\s*"
    r"(?:['\"].*?(?:approve|permit|sign|transfer|delegatecall)|"
    r"[a-zA-Z_$][\w$]*\s*\+)",
    re.IGNORECASE,
)

# Known library artifacts that use eval legitimately — NOT evasion
_EVAL_LIBRARY_EXCLUSIONS = (
    "getEvalledConstructor",   # es-abstract / get-intrinsic
    "AsyncGenerator",          # es-abstract
    "AsyncGeneratorFunction",  # es-abstract
    "%AsyncIteratorPrototype%", # get-intrinsic
    "goog.TRANSPILER",         # Google Closure
    "goog.hasBadLetScoping",   # Google Closure
    "globalData.frameRate",    # Lottie animation library
    "elem.data.op",            # Lottie animation library
    "elem.comp.globalData",    # Lottie animation library
    "lottie",                  # Lottie animation library
)

# Pattern 8: Computed property in window['eth' + 'ereum'] style
_WINDOW_COMPUTED = re.compile(
    r"window\s*\[\s*(?:"
    r"['\"][a-zA-Z]{2,8}['\"]\s*\+\s*['\"][a-zA-Z]{2,12}['\"]|"
    r"[a-zA-Z_$][\w$]*"
    r")\s*\]",
)

# Pattern 9: Template literal method construction
# e.g., contract[`${prefix}Approval${suffix}`]
_TEMPLATE_METHOD = re.compile(
    r"(?:contract|token|wallet|ethereum|solana)\s*\[\s*`[^`]*\$\{[^}]+\}[^`]*`\s*\]",
    re.IGNORECASE,
)

# Pattern 10: Method aliasing — assign wallet method to innocuous variable
# e.g., const f = contract.approve; ... f(spender, amount);
_METHOD_ALIAS = re.compile(
    r"(?:const|let|var)\s+([a-zA-Z_$][\w$]*)\s*=\s*"
    r"(?:contract|token|wallet|signer|provider)\s*\.\s*"
    r"(?:approve|setApprovalForAll|permit|transferFrom|increaseAllowance|"
    r"signTransaction|signAllTransactions|signMessage)\b",
    re.IGNORECASE,
)


def _reconstruct_concat(match: re.Match) -> str:
    """Reconstruct the concatenated string from a _STRING_CONCAT_METHOD match."""
    parts = [match.group(1), match.group(2)]
    if match.group(3):
        parts.append(match.group(3))
    return "".join(parts)


def _context_snippet(content: str, start: int, end: int, radius: int = 150) -> str:
    a = max(0, start - radius)
    b = min(len(content), end + radius)
    return content[a:b].replace("\n", " ").replace("\r", " ")


def _has_wallet_context(content: str, start: int, end: int, radius: int = 300) -> bool:
    """Check if there's a wallet/contract object reference nearby."""
    ctx_start = max(0, start - radius)
    ctx_end = min(len(content), end + radius)
    window = content[ctx_start:ctx_end]
    return bool(_WALLET_OBJECTS.search(window))


async def run(target: str, bucket: FindingBucket, assets: dict[str, Any]) -> None:
    seen: set[tuple[str, str]] = set()

    for asset_url, content in assets.get("text", {}).items():
        if not isinstance(content, str) or len(content) < 50:
            continue

        # --- String concatenation producing sensitive method names ---
        for match in _STRING_CONCAT_METHOD.finditer(content):
            assembled = _reconstruct_concat(match)
            if _SENSITIVE_FRAGMENTS.search(assembled):
                key = (asset_url, f"concat:{assembled}")
                if key in seen:
                    continue
                seen.add(key)
                bucket.add(Finding(
                    module="wallet.dispatch",
                    severity=Severity.HIGH,
                    title=f"Dynamic method assembly via concatenation: '{assembled}'",
                    target=asset_url,
                    detail=(
                        f"String concatenation produces wallet method name '{assembled}'. "
                        "This pattern is characteristic of drainer kits that evade "
                        "static analysis by never writing the full method name as a literal."
                    ),
                    evidence=_context_snippet(content, match.start(), match.end()),
                    remediation=(
                        "Legitimate code has no reason to split method names across "
                        "string literals. Audit the calling context — if the assembled "
                        "method is approve/permit/setApprovalForAll, treat as hostile."
                    ),
                ))

        # --- Array.join() method assembly ---
        for match in _ARRAY_JOIN_METHOD.finditer(content):
            # Extract the array elements and join them
            raw = match.group(0)
            parts = re.findall(r"['\"]([a-zA-Z]{1,12})['\"]", raw)
            assembled = "".join(parts)
            if _SENSITIVE_FRAGMENTS.search(assembled):
                key = (asset_url, f"join:{assembled}")
                if key in seen:
                    continue
                seen.add(key)
                bucket.add(Finding(
                    module="wallet.dispatch",
                    severity=Severity.HIGH,
                    title=f"Dynamic method assembly via array.join: '{assembled}'",
                    target=asset_url,
                    detail=(
                        f"Array join produces wallet method name '{assembled}'. "
                        "Evasion technique — the method name never appears as a "
                        "single string literal in the source."
                    ),
                    evidence=_context_snippet(content, match.start(), match.end()),
                    remediation=(
                        "This is an active evasion pattern. The assembled method "
                        "name should be verified against known drainer primitives."
                    ),
                ))

        # --- Bracket-notation dispatch on contract/wallet ---
        for match in _BRACKET_DISPATCH.finditer(content):
            var_name = match.group(1)
            # Skip common benign patterns (loop vars, well-known property access)
            if var_name in ("i", "j", "k", "key", "prop", "name", "type",
                            "length", "index", "id", "event", "action"):
                continue
            key = (asset_url, f"bracket:{var_name}")
            if key in seen:
                continue
            seen.add(key)
            bucket.add(Finding(
                module="wallet.dispatch",
                severity=Severity.MEDIUM,
                title=f"Computed property dispatch on contract object via [{var_name}]",
                target=asset_url,
                detail=(
                    f"Contract/wallet method invoked via computed property `[{var_name}]` "
                    "rather than direct `.method()` call. This hides the actual method "
                    "name from static analysis."
                ),
                evidence=_context_snippet(content, match.start(), match.end()),
                remediation=(
                    "Trace the variable to its definition. If it resolves to "
                    "approve/permit/setApprovalForAll, the code is actively evading detection."
                ),
            ))

        # --- .call()/.apply()/.bind() with contract target ---
        for match in _CALL_APPLY_BIND.finditer(content):
            fn_name = match.group(1)
            if fn_name in ("toString", "valueOf", "hasOwnProperty",
                           "addEventListener", "removeEventListener"):
                continue
            key = (asset_url, f"callapply:{fn_name}")
            if key in seen:
                continue
            seen.add(key)
            bucket.add(Finding(
                module="wallet.dispatch",
                severity=Severity.MEDIUM,
                title=f"Indirect invocation via {fn_name}.call/apply on contract",
                target=asset_url,
                detail=(
                    f"Function `{fn_name}` is invoked via .call/.apply/.bind with a "
                    "contract/wallet object as context. This pattern separates the "
                    "function reference from its invocation target."
                ),
                evidence=_context_snippet(content, match.start(), match.end()),
                remediation=(
                    "Identify what `{fn_name}` resolves to. Indirect invocation "
                    "on wallet objects is an evasion marker."
                ),
            ))

        # --- Reflect.apply / Function.prototype dispatch ---
        for match in _REFLECT_DISPATCH.finditer(content):
            if not _has_wallet_context(content, match.start(), match.end()):
                continue
            key = (asset_url, f"reflect:{match.start()}")
            if key in seen:
                continue
            seen.add(key)
            bucket.add(Finding(
                module="wallet.dispatch",
                severity=Severity.HIGH,
                title="Reflect.apply / Function.prototype dispatch near wallet context",
                target=asset_url,
                detail=(
                    "Low-level dispatch mechanism used near wallet/contract objects. "
                    "Reflect.apply and Function.prototype.call.call are advanced "
                    "evasion techniques that bypass all name-based detection."
                ),
                evidence=_context_snippet(content, match.start(), match.end()),
                remediation=(
                    "This is a strong evasion signal. Audit the full call chain — "
                    "what function is being applied and what arguments are passed."
                ),
            ))

        # --- Proxy wrapping wallet/contract ---
        for match in _PROXY_WRAP.finditer(content):
            key = (asset_url, f"proxy:{match.start()}")
            if key in seen:
                continue
            seen.add(key)
            bucket.add(Finding(
                module="wallet.dispatch",
                severity=Severity.HIGH,
                title="Proxy wrapping wallet/contract object",
                target=asset_url,
                detail=(
                    "A JavaScript Proxy is constructed around a wallet or contract "
                    "object. Proxies can intercept and modify all property access "
                    "and method calls — making the actual behavior invisible to "
                    "static analysis."
                ),
                evidence=_context_snippet(content, match.start(), match.end()),
                remediation=(
                    "Proxy-wrapped wallet objects are a severe red flag on a "
                    "wallet-facing site. The Proxy handler determines what "
                    "actually executes — audit the handler's get/apply traps."
                ),
            ))

        # --- eval/Function with wallet method fragments ---
        for match in _EVAL_DISPATCH.finditer(content):
            # v2.2.1: Skip known library artifacts that use eval legitimately
            snippet = content[max(0, match.start() - 100):match.end() + 100]
            if any(marker in snippet for marker in _EVAL_LIBRARY_EXCLUSIONS):
                continue
            key = (asset_url, f"eval:{match.start()}")
            if key in seen:
                continue
            seen.add(key)
            bucket.add(Finding(
                module="wallet.dispatch",
                severity=Severity.CRITICAL,
                title="eval/Function constructor assembles wallet method call",
                target=asset_url,
                detail=(
                    "Code uses eval(), new Function(), or timer-based execution "
                    "to construct or invoke a wallet-related method call at runtime. "
                    "This is the highest-confidence evasion technique — the actual "
                    "method call is invisible until execution time."
                ),
                evidence=_context_snippet(content, match.start(), match.end()),
                remediation=(
                    "Immediate investigation required. eval-based wallet method "
                    "assembly is never legitimate in production code."
                ),
            ))

        # --- window['eth' + 'ereum'] computed access ---
        for match in _WINDOW_COMPUTED.finditer(content):
            # Check if it's assembling a wallet provider name
            snippet = content[match.start():min(len(content), match.end() + 100)]
            if not re.search(r"(?i)request|sign|send|connect|enable", snippet):
                continue
            key = (asset_url, f"window_computed:{match.start()}")
            if key in seen:
                continue
            seen.add(key)
            bucket.add(Finding(
                module="wallet.dispatch",
                severity=Severity.HIGH,
                title="Computed window property access targeting wallet provider",
                target=asset_url,
                detail=(
                    "The code accesses window[computed_key] where the computed key "
                    "resolves to a wallet provider (ethereum/solana/phantom). This "
                    "hides which wallet provider is being accessed from static scan."
                ),
                evidence=_context_snippet(content, match.start(), match.end()),
                remediation=(
                    "Legitimate dApps access window.ethereum directly. Computed "
                    "access is an evasion pattern — audit what method is called."
                ),
            ))

        # --- Template literal method construction ---
        for match in _TEMPLATE_METHOD.finditer(content):
            key = (asset_url, f"template:{match.start()}")
            if key in seen:
                continue
            seen.add(key)
            bucket.add(Finding(
                module="wallet.dispatch",
                severity=Severity.HIGH,
                title="Template literal constructs contract method name",
                target=asset_url,
                detail=(
                    "A template literal with variable interpolation is used as "
                    "a computed property key on a contract/wallet object. The "
                    "actual method name depends on runtime variable values."
                ),
                evidence=_context_snippet(content, match.start(), match.end()),
                remediation=(
                    "Trace the interpolated variables to their definitions. "
                    "If they resolve to approval/signing primitives, treat as evasion."
                ),
            ))

        # --- Method aliasing (assign drainer method to innocuous var) ---
        for match in _METHOD_ALIAS.finditer(content):
            alias_name = match.group(1)
            key = (asset_url, f"alias:{alias_name}")
            if key in seen:
                continue
            seen.add(key)
            bucket.add(Finding(
                module="wallet.dispatch",
                severity=Severity.MEDIUM,
                title=f"Wallet method aliased to variable '{alias_name}'",
                target=asset_url,
                detail=(
                    f"A sensitive wallet method is assigned to variable `{alias_name}`, "
                    "separating the method reference from its later invocation. "
                    "Subsequent calls to `{alias_name}()` won't match method-name regexes."
                ),
                evidence=_context_snippet(content, match.start(), match.end()),
                remediation=(
                    "Method aliasing is a known evasion technique. The aliased "
                    "method retains its behavior — trace all call sites of the variable."
                ),
            ))
