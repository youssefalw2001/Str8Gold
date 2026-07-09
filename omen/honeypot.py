"""Live honeypot / ownership probes via eth_call.

Non-destructive. Only executes view-shaped calls. Never sends a tx.

Probes:
  - owner() / getOwner() / admin() -> is ownership renounced (0x0000...)?
  - paused() -> is the contract currently paused?
  - totalSupply(), decimals(), name(), symbol() -> gather token metadata
  - transfer(address,uint256) via eth_call from a known-empty wallet
    with a tiny value -> does it revert? If yes, that's a soft honeypot
    signal (any transfer from a fresh address fails).

Simulation-based buy/sell path testing requires a forked-state RPC
(Tenderly, Anvil, Foundry cheatcodes). We flag that as an optional
follow-up if --simulate-rpc is provided.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

import aiohttp

from omen.fetcher import eth_call
from omen.patterns import SEL

log = logging.getLogger("omen.honeypot")


# A wallet with (essentially) zero balance and no history — used as
# the impersonated caller in eth_call simulations. This is a well-known
# burn / test address, not the real Etherscan burn (which has txs).
IMPERSONATED_CALLER = "0x000000000000000000000000000000000000dead"

ZERO_ADDR = "0x0000000000000000000000000000000000000000"


@dataclass
class LiveState:
    owner: str | None = None
    ownership_renounced: bool = False
    is_paused: bool | None = None
    name: str | None = None
    symbol: str | None = None
    decimals: int | None = None
    total_supply: int | None = None
    transfer_dry_run_reverted: bool | None = None
    transfer_dry_run_note: str = ""
    errors: list[str] = field(default_factory=list)


def _pad(hex_no_prefix: str, length: int = 64) -> str:
    return hex_no_prefix.rjust(length, "0")


def _u256(val: int) -> str:
    return _pad(f"{val:x}")


def _encode_address(addr: str) -> str:
    a = addr.lower().removeprefix("0x")
    return _pad(a)


def _decode_uint(hex_str: str) -> int | None:
    try:
        return int(hex_str, 16)
    except (ValueError, TypeError):
        return None


def _decode_address(hex_str: str) -> str | None:
    if not hex_str or not hex_str.startswith("0x") or len(hex_str) < 66:
        return None
    return "0x" + hex_str[-40:]


def _decode_string(hex_str: str) -> str | None:
    """ABI-decode a `string` return value."""
    if not hex_str or not hex_str.startswith("0x") or len(hex_str) < 130:
        return None
    try:
        raw = bytes.fromhex(hex_str[2:])
        # offset (32) + length (32) + data
        length = int.from_bytes(raw[32:64], "big")
        if length == 0 or length > len(raw) - 64:
            return None
        return raw[64 : 64 + length].decode("utf-8", errors="replace")
    except Exception:
        return None


async def _try_call(
    session: aiohttp.ClientSession, rpc_url: str,
    to: str, data: str,
) -> str | None:
    return await eth_call(session, rpc_url, to, data)


async def probe_live_state(
    session: aiohttp.ClientSession, rpc_url: str, address: str,
) -> LiveState:
    state = LiveState()

    # owner() -> address
    for sel in (SEL["owner()"], SEL["getOwner()"], SEL["admin()"]):
        result = await _try_call(session, rpc_url, address, "0x" + sel)
        if result and result != "0x" and len(result) >= 66:
            state.owner = _decode_address(result)
            break

    if state.owner is not None:
        state.ownership_renounced = state.owner.lower() == ZERO_ADDR

    # paused() -> bool
    result = await _try_call(session, rpc_url, address, "0x" + SEL["paused()"])
    if result and result != "0x":
        state.is_paused = bool(_decode_uint(result))

    # name() / symbol() / decimals() / totalSupply()
    name_result = await _try_call(session, rpc_url, address,
                                    "0x06fdde03")  # name()
    if name_result:
        state.name = _decode_string(name_result)

    sym_result = await _try_call(session, rpc_url, address,
                                   "0x95d89b41")  # symbol()
    if sym_result:
        state.symbol = _decode_string(sym_result)

    dec_result = await _try_call(session, rpc_url, address,
                                   "0x313ce567")  # decimals()
    if dec_result and dec_result != "0x":
        state.decimals = _decode_uint(dec_result)

    total_result = await _try_call(session, rpc_url, address,
                                     "0x" + SEL["totalSupply()"])
    if total_result and total_result != "0x":
        state.total_supply = _decode_uint(total_result)

    # transfer() dry-run: from IMPERSONATED_CALLER (zero balance), send 1
    # to zero-addr. If the contract implements standard ERC-20, this
    # should REVERT (insufficient balance). If it reverts with a
    # non-balance reason ("blacklisted", "paused", etc.), that's the
    # signal we're after.
    payload = {
        "to": address,
        "data": ("0x" + SEL["transfer(address,uint256)"] +
                 _encode_address(ZERO_ADDR) + _u256(1)),
        "from": IMPERSONATED_CALLER,
    }
    try:
        async with session.post(
            rpc_url,
            json={"jsonrpc": "2.0", "id": 1, "method": "eth_call",
                  "params": [payload, "latest"]},
            timeout=aiohttp.ClientTimeout(total=12),
        ) as r:
            resp = await r.json()
        if "error" in resp:
            err_msg = str(resp["error"].get("message") or "")
            data_msg = str(resp["error"].get("data") or "")
            combined = f"{err_msg} | {data_msg}".lower()
            state.transfer_dry_run_reverted = True
            state.transfer_dry_run_note = f"{err_msg}; data={data_msg[:200]}"

            # Distinguish balance vs. suspicious revert
            suspicious = any(k in combined for k in (
                "blacklist", "paused", "not allowed", "forbidden",
                "restricted", "trading", "frozen", "cannot transfer",
                "sell disabled", "buy disabled",
            ))
            if suspicious:
                state.transfer_dry_run_note = (
                    f"SUSPICIOUS revert reason: {state.transfer_dry_run_note}"
                )
        else:
            state.transfer_dry_run_reverted = False
    except Exception as e:
        state.errors.append(f"transfer dry-run failed: {e}")

    return state
