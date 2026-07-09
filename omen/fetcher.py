"""EVM + Solana chain fetchers over JSON-RPC.

EVM path uses eth_getCode + eth_call. Public RPC endpoints are used by
default; override with --rpc-url. Never sends transactions, only reads.

Solana path uses getAccountInfo + getSignaturesForAddress. Solana is
returned as ancillary data — the static rug analysis is EVM-only.
"""
from __future__ import annotations

import asyncio
import base64
import logging
from dataclasses import dataclass
from typing import Any

import aiohttp

log = logging.getLogger("omen.fetcher")


# chain_name -> (chain_id, default_rpc, block_explorer)
EVM_CHAINS: dict[str, tuple[int, str, str]] = {
    "ethereum": (1, "https://eth.llamarpc.com", "https://etherscan.io"),
    "bsc": (56, "https://bsc-dataseed.binance.org", "https://bscscan.com"),
    "polygon": (137, "https://polygon-rpc.com", "https://polygonscan.com"),
    "arbitrum": (42161, "https://arb1.arbitrum.io/rpc", "https://arbiscan.io"),
    "optimism": (10, "https://mainnet.optimism.io", "https://optimistic.etherscan.io"),
    "base": (8453, "https://mainnet.base.org", "https://basescan.org"),
    "avalanche": (43114, "https://api.avax.network/ext/bc/C/rpc", "https://snowtrace.io"),
    "fantom": (250, "https://rpc.ftm.tools", "https://ftmscan.com"),
    "linea": (59144, "https://rpc.linea.build", "https://lineascan.build"),
    "scroll": (534352, "https://rpc.scroll.io", "https://scrollscan.com"),
}

SOLANA_RPC = "https://api.mainnet-beta.solana.com"


@dataclass
class EvmContract:
    address: str
    chain: str
    chain_id: int
    bytecode_hex: str          # 0x-prefixed
    bytecode_bytes: bytes
    is_deployed: bool          # False if getCode returned 0x
    rpc_url: str


@dataclass
class SolanaAccount:
    address: str
    exists: bool
    executable: bool
    owner_program: str
    lamports: int
    data_len: int
    upgrade_authority: str | None    # for BPF programs — set if still upgradeable
    freeze_authority: str | None     # for SPL mints
    mint_authority: str | None       # for SPL mints


async def _rpc(
    session: aiohttp.ClientSession, url: str, method: str, params: list[Any],
    timeout: float = 15.0,
) -> Any:
    payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    try:
        async with session.post(
            url, json=payload,
            timeout=aiohttp.ClientTimeout(total=timeout),
        ) as r:
            data = await r.json()
    except Exception as e:
        log.warning("rpc %s %s failed: %s", url, method, e)
        return None
    if "error" in data:
        log.debug("rpc error: %s", data["error"])
        return None
    return data.get("result")


def resolve_evm_rpc(chain: str, override_url: str | None = None) -> tuple[int, str]:
    if chain not in EVM_CHAINS:
        raise ValueError(
            f"Unknown chain '{chain}'. Supported: {', '.join(EVM_CHAINS)}"
        )
    chain_id, default_url, _ = EVM_CHAINS[chain]
    return chain_id, override_url or default_url


async def fetch_evm_contract(
    session: aiohttp.ClientSession, address: str, chain: str,
    *, rpc_url: str | None = None,
) -> EvmContract:
    chain_id, url = resolve_evm_rpc(chain, rpc_url)
    address = address.lower()
    if not address.startswith("0x") or len(address) != 42:
        raise ValueError(f"Not a well-formed EVM address: {address}")

    code = await _rpc(session, url, "eth_getCode", [address, "latest"])
    code = code or "0x"
    body = bytes.fromhex(code[2:]) if code and code != "0x" else b""

    return EvmContract(
        address=address, chain=chain, chain_id=chain_id,
        bytecode_hex=code, bytecode_bytes=body,
        is_deployed=len(body) > 0, rpc_url=url,
    )


async def eth_call(
    session: aiohttp.ClientSession, rpc_url: str,
    to: str, data: str,
) -> str | None:
    """Execute a read-only call. Returns the hex return-data or None on revert."""
    return await _rpc(
        session, rpc_url, "eth_call",
        [{"to": to, "data": data}, "latest"],
    )


async def fetch_solana_account(
    session: aiohttp.ClientSession, address: str,
    *, rpc_url: str = SOLANA_RPC,
) -> SolanaAccount:
    result = await _rpc(session, rpc_url, "getAccountInfo",
                         [address, {"encoding": "base64"}])
    if not result or not result.get("value"):
        return SolanaAccount(
            address=address, exists=False, executable=False,
            owner_program="", lamports=0, data_len=0,
            upgrade_authority=None, freeze_authority=None, mint_authority=None,
        )
    v = result["value"]
    data_b64 = v.get("data", ["", ""])[0]
    try:
        data_bytes = base64.b64decode(data_b64) if data_b64 else b""
    except Exception:
        data_bytes = b""
    executable = bool(v.get("executable"))
    owner_prog = v.get("owner") or ""

    # SPL-Mint layout (Token Program): first 4 bytes = mint_authority_option,
    # then 32 bytes mint_authority, then 8 supply, then 1 decimals, then
    # 1 initialized, then 4 freeze_authority_option, then 32 freeze_authority
    mint_auth = freeze_auth = None
    SPL_TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
    if owner_prog == SPL_TOKEN_PROGRAM and len(data_bytes) >= 82:
        if int.from_bytes(data_bytes[0:4], "little") == 1:
            mint_auth = _b58encode(data_bytes[4:36])
        if int.from_bytes(data_bytes[46:50], "little") == 1:
            freeze_auth = _b58encode(data_bytes[50:82])

    # BPF Loader Upgradeable program layout: authority stored in the
    # ProgramData account, which is separate. Here we just flag whether
    # the account belongs to the upgradeable loader.
    upgrade_auth = None
    if owner_prog == "BPFLoaderUpgradeab1e11111111111111111111111":
        upgrade_auth = "check_program_data_account"

    return SolanaAccount(
        address=address, exists=True, executable=executable,
        owner_program=owner_prog,
        lamports=v.get("lamports", 0),
        data_len=len(data_bytes),
        upgrade_authority=upgrade_auth,
        freeze_authority=freeze_auth,
        mint_authority=mint_auth,
    )


_BASE58_ALPHABET = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58encode(b: bytes) -> str:
    n = int.from_bytes(b, "big")
    out = bytearray()
    while n > 0:
        n, r = divmod(n, 58)
        out.append(_BASE58_ALPHABET[r])
    # preserve leading zero bytes
    for byte in b:
        if byte == 0:
            out.append(_BASE58_ALPHABET[0])
        else:
            break
    return bytes(reversed(out)).decode("ascii")
