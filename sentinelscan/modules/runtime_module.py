"""Headless-browser runtime instrumentation.

This module is the runtime counterpart to the static wallet-intent decoder.
It launches a headless Chromium, injects a shim that replaces
``window.ethereum`` and ``window.solana`` before any site JS executes, then
navigates to the target and captures every wallet call the page attempts.

The shim never signs anything — it records every request and returns a
plausible stub so the page's promise-based flow keeps moving. That lets
us observe how many prompts the page tries to fire, what methods it
uses, what calldata it wants signed, and whether any of that resolves
to the well-known drainer primitives (approve MaxUint256,
setApprovalForAll(op, true), permit, permit2, delegatecall on unknown
targets, eth_sign).

Playwright is a soft dependency. If it is not installed, the module is a
no-op and the scan proceeds normally. Install with::

    pip install "sentinelscan[runtime]"
    playwright install chromium

Runtime scans are gated behind an explicit CLI flag (``--runtime``)
because they are heavier than the static pipeline (~5-20s per target).
"""
from __future__ import annotations

import json
import re
from typing import Any

from ..findings import Finding, FindingBucket, Severity
from ..intel_data import (
    APPROVAL_SINKS,
    KNOWN_DRAINER_ETH,
    KNOWN_DRAINER_SOL,
    UNLIMITED_AMOUNT_MARKERS,
)


# ---------------------------------------------------------------------------
# Injected shim — installed as an init script *before* any page script runs.
# ---------------------------------------------------------------------------
# The shim:
#   1) Defines fake `window.ethereum` and `window.solana` with the surface
#      area sites expect (isMetaMask, isPhantom, request(), signMessage(),
#      signAndSendTransaction(), signAllTransactions()).
#   2) Every call is pushed into `window.__sentinel_calls`.
#   3) Every call resolves with a plausible stub so app flow keeps moving
#      without ever performing a real signature.
#
# Note: this is defensive instrumentation on a browser we own. It never
# talks to a real wallet or signs anything.
_SHIM_SCRIPT = r"""
(() => {
  const trap = (channel) => (...args) => {
    try {
      window.__sentinel_calls.push({
        channel,
        args: JSON.parse(JSON.stringify(args, (_, v) =>
          typeof v === 'bigint' ? v.toString() : v)),
        ts: Date.now(),
      });
    } catch (_e) {
      window.__sentinel_calls.push({ channel, args: null, ts: Date.now() });
    }
  };

  const FAKE_ETH_ADDRESS = '0x0000000000000000000000000000000000000042';
  const FAKE_SOL_ADDRESS = 'SentineIObsvr11111111111111111111111111111111';
  const FAKE_CHAIN_ID = '0x1';

  window.__sentinel_calls = [];

  // --- Ethereum shim ------------------------------------------------------
  const ethShim = {
    isMetaMask: true,
    isConnected: () => true,
    chainId: FAKE_CHAIN_ID,
    networkVersion: '1',
    selectedAddress: FAKE_ETH_ADDRESS,
    request: (payload) => {
      trap('ethereum.request')(payload);
      const method = payload && payload.method;
      switch (method) {
        case 'eth_requestAccounts':
        case 'eth_accounts':
          return Promise.resolve([FAKE_ETH_ADDRESS]);
        case 'eth_chainId':
        case 'net_version':
          return Promise.resolve(FAKE_CHAIN_ID);
        case 'eth_sendTransaction':
        case 'eth_signTransaction':
          return Promise.resolve(
            '0x' + '0'.repeat(63) + '1',
          );
        case 'eth_sign':
        case 'personal_sign':
        case 'eth_signTypedData':
        case 'eth_signTypedData_v3':
        case 'eth_signTypedData_v4':
          return Promise.resolve('0x' + '0'.repeat(130));
        case 'wallet_switchEthereumChain':
        case 'wallet_addEthereumChain':
        case 'wallet_watchAsset':
          return Promise.resolve(null);
        default:
          return Promise.resolve(null);
      }
    },
    on: (event, cb) => { trap('ethereum.on')(event); return ethShim; },
    removeListener: () => ethShim,
    enable: () => Promise.resolve([FAKE_ETH_ADDRESS]),
    send: (method, params) =>
      ethShim.request({ method, params }),
    sendAsync: (payload, cb) => {
      trap('ethereum.sendAsync')(payload);
      cb && cb(null, { result: null });
    },
  };
  Object.defineProperty(window, 'ethereum', {
    value: ethShim, writable: false, configurable: false,
  });
  // Some sites look for the older web3.currentProvider surface
  window.web3 = { currentProvider: ethShim };

  // --- Solana shim (Phantom-shaped) --------------------------------------
  const solShim = {
    isPhantom: true,
    isConnected: true,
    publicKey: { toString: () => FAKE_SOL_ADDRESS, toBase58: () => FAKE_SOL_ADDRESS },
    connect: (opts) => {
      trap('solana.connect')(opts);
      return Promise.resolve({ publicKey: solShim.publicKey });
    },
    disconnect: () => Promise.resolve(),
    signMessage: (msg) => {
      trap('solana.signMessage')(Array.from(msg || []));
      return Promise.resolve({ signature: new Uint8Array(64) });
    },
    signTransaction: (tx) => {
      trap('solana.signTransaction')(_extractTxShape(tx));
      return Promise.resolve(tx);
    },
    signAllTransactions: (txs) => {
      trap('solana.signAllTransactions')((txs || []).map(_extractTxShape));
      return Promise.resolve(txs);
    },
    signAndSendTransaction: (tx) => {
      trap('solana.signAndSendTransaction')(_extractTxShape(tx));
      return Promise.resolve({ signature: 'stub_sig_11111111111111111111111' });
    },
    on: (event, cb) => { trap('solana.on')(event); return solShim; },
    request: (payload) => {
      trap('solana.request')(payload);
      return Promise.resolve({ publicKey: FAKE_SOL_ADDRESS });
    },
  };
  Object.defineProperty(window, 'solana', {
    value: solShim, writable: false, configurable: false,
  });
  window.phantom = { solana: solShim };
  window.solflare = solShim;
  window.backpack = { solana: solShim };

  function _extractTxShape(tx) {
    if (!tx) return null;
    try {
      const out = { kind: tx.constructor && tx.constructor.name };
      if (tx.instructions) {
        out.instructions = (tx.instructions || []).map(ix => ({
          programId: ix.programId && ix.programId.toString && ix.programId.toString(),
          keys: (ix.keys || []).map(k => ({
            pubkey: k.pubkey && k.pubkey.toString && k.pubkey.toString(),
            isSigner: !!k.isSigner, isWritable: !!k.isWritable,
          })),
          data: ix.data ? Array.from(ix.data).slice(0, 256) : null,
        }));
      }
      if (tx.message && tx.message.accountKeys) {
        out.accountKeys = (tx.message.accountKeys || [])
          .map(k => k && k.toString && k.toString())
          .filter(Boolean);
      }
      return out;
    } catch (_e) {
      return { kind: '(unserializable)' };
    }
  }

  // --- Auto-click "connect" buttons after DOM settles --------------------
  // Many dApps require a click before firing wallet requests. We do a
  // best-effort auto-click of the most common connect/enter surfaces.
  const CONNECT_TEXT = /^\s*(?:connect(?:\s+wallet)?|enter\s*(?:app|dapp)?|launch\s*app|open\s*app|start|log\s*in|sign\s*in)\s*$/i;
  setTimeout(() => {
    try {
      const nodes = document.querySelectorAll('button, a, [role="button"]');
      for (const el of nodes) {
        const t = (el.innerText || el.textContent || '').trim();
        if (CONNECT_TEXT.test(t)) {
          try { el.click(); } catch (_) { /* keep going */ }
        }
      }
    } catch (_) { /* nothing */ }
  }, 1500);
})();
"""


# ---------------------------------------------------------------------------
# Static classification of captured calls
# ---------------------------------------------------------------------------
_ETH_ADDR = re.compile(r"0x[a-fA-F0-9]{40}")
# ERC-20 approve selector: 0x095ea7b3 spender(32) value(32)
# ERC-721/1155 setApprovalForAll: 0xa22cb465 operator(32) approved(32)
# ERC-2612 permit: 0xd505accf owner(32) spender(32) value(32) deadline(32) v(32) r(32) s(32)
# Uniswap Permit2 permit: 0x2b67b570 ...
# delegatecall: not a selector; detect through method or contract behavior.
_APPROVE_SELECTOR = "0x095ea7b3"
_SETAPPROVALFORALL_SELECTOR = "0xa22cb465"
_PERMIT_SELECTOR = "0xd505accf"


def _decode_word(hexdata: str, index: int) -> str:
    """Return the 32-byte word at ``index`` (0-based) from `hexdata`."""
    start = 2 + 8 + index * 64  # skip 0x + 4-byte selector + prior words
    return hexdata[start:start + 64]


def _addr_from_word(word: str) -> str:
    return "0x" + word[-40:].lower() if len(word) == 64 else ""


def _uint_from_word(word: str) -> int:
    try:
        return int(word, 16)
    except (ValueError, TypeError):
        return 0


_UNLIMITED_INT = 2 ** 256 - 1


def _classify_calldata(to_addr: str, data: str) -> list[tuple[Severity, str]]:
    """Return list of (severity, note) for an eth_sendTransaction payload."""
    notes: list[tuple[Severity, str]] = []
    if not isinstance(data, str) or not data.startswith("0x") or len(data) < 10:
        return notes
    selector = data[:10].lower()

    to_low = (to_addr or "").lower()
    if to_low and to_low in KNOWN_DRAINER_ETH:
        notes.append((Severity.CRITICAL,
                      f"transaction target matches known drainer wallet: {to_low}"))

    if selector == _APPROVE_SELECTOR and len(data) >= 138:
        spender = _addr_from_word(_decode_word(data, 0))
        amount = _uint_from_word(_decode_word(data, 1))
        if amount == _UNLIMITED_INT:
            notes.append((Severity.CRITICAL,
                          f"approve() with unlimited allowance to {spender}"))
        elif amount >= _UNLIMITED_INT // 2:
            notes.append((Severity.HIGH,
                          f"approve() with effectively-unlimited allowance to {spender}"))
        if spender.lower() in KNOWN_DRAINER_ETH:
            notes.append((Severity.CRITICAL,
                          f"approve spender is a known drainer wallet: {spender}"))
    elif selector == _SETAPPROVALFORALL_SELECTOR and len(data) >= 138:
        operator = _addr_from_word(_decode_word(data, 0))
        approved = _uint_from_word(_decode_word(data, 1))
        if approved != 0:
            notes.append((Severity.HIGH,
                          f"setApprovalForAll(operator={operator}, true) — "
                          "mass NFT approval requested"))
        if operator.lower() in KNOWN_DRAINER_ETH:
            notes.append((Severity.CRITICAL,
                          f"setApprovalForAll operator is a known drainer: {operator}"))
    elif selector == _PERMIT_SELECTOR and len(data) >= 458:
        spender = _addr_from_word(_decode_word(data, 1))
        value = _uint_from_word(_decode_word(data, 2))
        deadline = _uint_from_word(_decode_word(data, 3))
        if value == _UNLIMITED_INT:
            notes.append((Severity.CRITICAL,
                          f"permit() with unlimited value to {spender}"))
        if deadline >= 4102444800:  # 2100-01-01
            notes.append((Severity.HIGH,
                          f"permit() deadline in year 2100+ (effectively infinite)"))
        if spender.lower() in KNOWN_DRAINER_ETH:
            notes.append((Severity.CRITICAL,
                          f"permit spender is a known drainer wallet: {spender}"))

    return notes


def _classify_eth_call(call: dict) -> list[tuple[Severity, str, str]]:
    """Return list of (severity, note, method) tuples for a captured call."""
    out: list[tuple[Severity, str, str]] = []
    args = call.get("args") or []
    if not args:
        return out
    payload = args[0]
    if not isinstance(payload, dict):
        return out
    method = str(payload.get("method") or "")
    params = payload.get("params") or []

    if method == "eth_sendTransaction" and isinstance(params, list) and params:
        tx = params[0] if isinstance(params[0], dict) else {}
        for sev, note in _classify_calldata(
            str(tx.get("to") or ""), str(tx.get("data") or ""),
        ):
            out.append((sev, note, method))
    elif method in ("eth_sign",):
        out.append((Severity.HIGH,
                    "site requested eth_sign — signs arbitrary 32-byte digests, "
                    "wallets warn heavily against this",
                    method))
    elif method in ("eth_signTypedData_v3", "eth_signTypedData_v4"):
        # Inspect for permit-shaped typed-data messages.
        payload_json = json.dumps(params).lower()
        if '"permit"' in payload_json or '"permitsingle"' in payload_json:
            out.append((Severity.HIGH,
                        f"site requested {method} for a Permit-shaped message — "
                        "offline approval signature",
                        method))
    return out


def _classify_sol_call(call: dict) -> list[tuple[Severity, str, str]]:
    out: list[tuple[Severity, str, str]] = []
    channel = str(call.get("channel") or "")
    args = call.get("args") or []
    if channel == "solana.signAllTransactions":
        out.append((Severity.MEDIUM,
                    "site requested signAllTransactions — verify each "
                    "transaction is user-initiated",
                    channel))
    elif channel == "solana.signAndSendTransaction":
        # Inspect account keys for known drainer addresses
        if args and isinstance(args[0], dict):
            keys = args[0].get("accountKeys") or []
            for k in keys:
                if isinstance(k, str) and k in KNOWN_DRAINER_SOL:
                    out.append((Severity.CRITICAL,
                                f"transaction references known drainer address: {k}",
                                channel))
    return out


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------
async def run(
    target: str, bucket: FindingBucket, assets: dict[str, Any],
    nav_timeout_s: float = 25.0, dwell_s: float = 6.0,
) -> None:
    try:
        from playwright.async_api import async_playwright
    except ImportError:
        # Soft dependency — surface a single INFO so operators know why
        # runtime findings are absent, then no-op.
        bucket.add(Finding(
            module="runtime",
            severity=Severity.INFO,
            title="Runtime module skipped: Playwright not installed",
            target=target,
            detail=(
                "Install with `pip install \"sentinelscan[runtime]\"` and "
                "`playwright install chromium` to enable headless wallet "
                "instrumentation."
            ),
        ))
        return

    calls: list[dict] = []
    nav_error: str | None = None

    try:
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(
                headless=True,
                args=[
                    "--disable-blink-features=AutomationControlled",
                    "--no-sandbox",
                    "--disable-dev-shm-usage",
                ],
            )
            try:
                context = await browser.new_context(
                    user_agent=(
                        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                        "AppleWebKit/537.36 (KHTML, like Gecko) "
                        "Chrome/120.0.0.0 Safari/537.36 SentinelScan/2.1"
                    ),
                    ignore_https_errors=True,
                    viewport={"width": 1366, "height": 900},
                )
                await context.add_init_script(_SHIM_SCRIPT)
                page = await context.new_page()
                try:
                    await page.goto(
                        target,
                        timeout=int(nav_timeout_s * 1000),
                        wait_until="domcontentloaded",
                    )
                except Exception as exc:  # noqa: BLE001 — playwright surfaces many types
                    nav_error = f"navigation error: {exc}"
                # Let async code and auto-clicks settle
                try:
                    await page.wait_for_load_state(
                        "networkidle", timeout=int(dwell_s * 1000),
                    )
                except Exception:  # noqa: BLE001
                    pass
                await page.wait_for_timeout(int(dwell_s * 1000))
                # Read captured calls
                try:
                    calls = await page.evaluate(
                        "() => (window.__sentinel_calls || []).slice(0, 500)"
                    )
                    if not isinstance(calls, list):
                        calls = []
                except Exception:  # noqa: BLE001
                    calls = []
            finally:
                await browser.close()
    except Exception as exc:  # noqa: BLE001
        bucket.add(Finding(
            module="runtime",
            severity=Severity.INFO,
            title="Runtime module failed to launch",
            target=target,
            detail=f"Playwright error: {exc}",
        ))
        return

    if nav_error:
        bucket.add(Finding(
            module="runtime",
            severity=Severity.LOW,
            title="Runtime navigation warning",
            target=target,
            detail=nav_error,
        ))

    # Attribute: how noisy was the wallet surface?
    if calls:
        bucket.add(Finding(
            module="runtime",
            severity=Severity.INFO,
            title=f"Wallet interaction surface observed: {len(calls)} call(s)",
            target=target,
            detail=(
                "Distinct channels: " +
                ", ".join(sorted({str(c.get('channel', '?')) for c in calls}))
            ),
        ))

    # Classify each captured call
    seen_signatures: set[tuple[str, str]] = set()
    for call in calls:
        channel = str(call.get("channel") or "")
        classified: list[tuple[Severity, str, str]] = []
        if channel.startswith("ethereum."):
            classified.extend(_classify_eth_call(call))
        elif channel.startswith("solana."):
            classified.extend(_classify_sol_call(call))
        for sev, note, method in classified:
            key = (channel, note[:80])
            if key in seen_signatures:
                continue
            seen_signatures.add(key)
            narrative = APPROVAL_SINKS.get(method.split(".")[-1], "")
            bucket.add(Finding(
                module="runtime.wallet",
                severity=sev,
                title=f"Runtime wallet request: {method or channel}",
                target=target,
                detail=(note + (f" — {narrative}" if narrative else "")).strip(),
                evidence=json.dumps(call, default=str)[:800],
                remediation=(
                    "This was captured live from the running page. Verify the "
                    "primitive is invoked with user-supplied arguments in an "
                    "explicit, bounded scope. For approvals, cap the amount; "
                    "never hardcode spender/operator addresses in a client bundle."
                ),
            ))
