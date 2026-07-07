"""KeyHunter CLI — orchestrate harvest, extract, validate, verify."""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from rich import box
from rich.console import Console
from rich.table import Table

from .apikey_probe import PROBES
from .candidates import Candidate, extract
from .crypto_check import (
    is_known_test_evm_key,
    validate_evm_private_key,
    validate_mnemonic,
    validate_solana_base58_key,
    validate_solana_keypair_array,
)
from .filters import looks_like_non_key_hex
from .harvest import harvest, session
from .onchain import (
    DEFAULT_ETH_RPC,
    DEFAULT_SOL_RPC,
    evm_activity,
    solana_activity,
)

try:
    from bip_utils import (
        Bip39SeedGenerator,
        Bip44,
        Bip44Changes,
        Bip44Coins,
    )

    _HAS_BIP44 = True
except ImportError:
    _HAS_BIP44 = False


CONFIDENCE_RANK = {
    "pattern": 1,
    "test_vector": 2,
    "crypto_valid": 3,
    "api_confirmed": 4,
    "active_on_chain": 5,
}



@dataclass(slots=True)
class Leak:
    kind: str
    confidence: str
    value_preview: str
    address: str | None
    source: str
    context: str
    activity: dict = field(default_factory=dict)
    notes: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def _preview(value: str, keep_start: int = 6, keep_end: int = 4) -> str:
    if len(value) <= keep_start + keep_end + 3:
        return value
    return f"{value[:keep_start]}...{value[-keep_end:]}"


def _derive_from_mnemonic(phrase: str) -> tuple[str | None, str | None]:
    """Return (eth_addr, sol_addr) from a valid BIP39 phrase, or (None, None)."""
    if not _HAS_BIP44:
        return None, None
    try:
        seed = Bip39SeedGenerator(phrase.strip()).Generate()
    except Exception:
        return None, None
    eth = sol = None
    try:
        eth = (
            Bip44.FromSeed(seed, Bip44Coins.ETHEREUM)
            .Purpose().Coin().Account(0)
            .Change(Bip44Changes.CHAIN_EXT)
            .AddressIndex(0).PublicKey().ToAddress()
        )
    except Exception:
        pass
    try:
        sol = (
            Bip44.FromSeed(seed, Bip44Coins.SOLANA)
            .Purpose().Coin().Account(0)
            .Change(Bip44Changes.CHAIN_EXT)
            .AddressIndex(0).PublicKey().ToAddress()
        )
    except Exception:
        pass
    return eth, sol



async def _classify(
    c: Candidate, s, *,
    do_onchain: bool, sol_rpc: str, eth_rpc: str, probe_apikeys: bool,
) -> Leak | None:
    v = c.value

    if c.kind == "solana_b58":
        ok, addr = validate_solana_base58_key(v)
        if not ok:
            return None
        leak = Leak(
            kind=c.kind, confidence="crypto_valid",
            value_preview=_preview(v), address=addr,
            source=c.source, context=c.context,
        )
        if do_onchain:
            leak.activity = await solana_activity(s, addr, sol_rpc)
            if leak.activity.get("lamports", 0) > 0 or leak.activity.get("signatures", 0):
                leak.confidence = "active_on_chain"
        return leak

    if c.kind == "solana_array":
        ok, addr = validate_solana_keypair_array(v)
        if not ok:
            return None
        leak = Leak(
            kind=c.kind, confidence="crypto_valid",
            value_preview="[..." + str(len(v.split(","))) + " ints...]",
            address=addr, source=c.source, context=c.context,
        )
        if do_onchain:
            leak.activity = await solana_activity(s, addr, sol_rpc)
            if leak.activity.get("lamports", 0) > 0 or leak.activity.get("signatures", 0):
                leak.confidence = "active_on_chain"
        return leak

    if c.kind == "evm_hex":
        ok, addr = validate_evm_private_key(v)
        if not ok:
            return None
        if is_known_test_evm_key(v):
            return Leak(
                kind=c.kind, confidence="test_vector",
                value_preview=_preview(v), address=addr,
                source=c.source, context=c.context,
                notes="Known dev/test key (Anvil/Hardhat); drained on any live chain.",
            )
        # Context filter — every 64-hex integer in [1, n-1] is a valid
        # secp256k1 scalar, so curve constants, event-topic hashes, and
        # storage slots all pass math validation. If the surrounding text
        # strongly indicates a constant/hash, drop the finding entirely.
        if looks_like_non_key_hex(c.context):
            return None
        leak = Leak(
            kind=c.kind, confidence="crypto_valid",
            value_preview=_preview(v), address=addr,
            source=c.source, context=c.context,
        )
        if do_onchain:
            leak.activity = await evm_activity(s, addr, eth_rpc)
            if leak.activity.get("wei", 0) > 0 or leak.activity.get("nonce", 0) > 0:
                leak.confidence = "active_on_chain"
        return leak



    if c.kind == "mnemonic":
        ok, _seed_hex, is_test = validate_mnemonic(v)
        if not ok:
            return None
        eth_addr, sol_addr = _derive_from_mnemonic(v)
        if is_test:
            return Leak(
                kind=c.kind, confidence="test_vector",
                value_preview=_preview(v, keep_start=12, keep_end=8),
                address=eth_addr or sol_addr,
                source=c.source, context=c.context,
                activity={"derived_eth": eth_addr, "derived_sol": sol_addr},
                notes="Known public test mnemonic; funds drained on any live chain.",
            )
        leak = Leak(
            kind=c.kind, confidence="crypto_valid",
            value_preview=_preview(v, keep_start=12, keep_end=8),
            address=eth_addr or sol_addr,
            source=c.source, context=c.context,
            activity={"derived_eth": eth_addr, "derived_sol": sol_addr},
        )
        if do_onchain:
            if eth_addr:
                act = await evm_activity(s, eth_addr, eth_rpc)
                if act.get("wei", 0) > 0 or act.get("nonce", 0) > 0:
                    leak.confidence = "active_on_chain"
                    leak.activity["eth"] = act
            if sol_addr:
                act = await solana_activity(s, sol_addr, sol_rpc)
                if act.get("lamports", 0) > 0 or act.get("signatures", 0):
                    leak.confidence = "active_on_chain"
                    leak.activity["sol"] = act
        return leak

    if c.kind.startswith("apikey:"):
        leak = Leak(
            kind=c.kind, confidence="pattern",
            value_preview=_preview(v), address=None,
            source=c.source, context=c.context,
        )
        if probe_apikeys and c.kind in PROBES:
            ok, body = await PROBES[c.kind](s, v)
            leak.notes = body
            if ok:
                leak.confidence = "api_confirmed"
        return leak

    if c.kind == "pem_private_key":
        return Leak(
            kind=c.kind, confidence="crypto_valid",
            value_preview="-----BEGIN PRIVATE KEY-----...",
            address=None, source=c.source, context=c.context,
        )
    return None



async def hunt(
    target: str, *,
    include_wayback: bool = False, wayback_limit: int = 10,
    do_onchain: bool = True, probe_apikeys: bool = False,
    sol_rpc: str = DEFAULT_SOL_RPC, eth_rpc: str = DEFAULT_ETH_RPC,
    concurrency: int = 20, timeout: float = 20.0,
) -> list[Leak]:
    async with session(concurrency=concurrency, timeout=timeout) as s:
        assets = await harvest(
            target, s,
            include_wayback=include_wayback, wayback_limit=wayback_limit,
        )
        candidates: list[Candidate] = []
        for url, content in assets.items():
            candidates.extend(extract(url, content))
        sem = asyncio.Semaphore(10)

        async def classify(c: Candidate) -> Leak | None:
            async with sem:
                return await _classify(
                    c, s,
                    do_onchain=do_onchain, sol_rpc=sol_rpc,
                    eth_rpc=eth_rpc, probe_apikeys=probe_apikeys,
                )

        results = await asyncio.gather(*(classify(c) for c in candidates))
    return [r for r in results if r is not None]


_CONF_STYLE = {
    "active_on_chain": "bold red on white",
    "api_confirmed": "bold red",
    "crypto_valid": "yellow",
    "test_vector": "cyan",
    "pattern": "dim",
}


def _render(console: Console, target: str, leaks: list[Leak]) -> None:
    console.print(f"\n[bold]== {target} ==[/bold]")
    if not leaks:
        console.print("[green]No cryptographically-valid leaks found.[/green]")
        return
    ranked = sorted(leaks, key=lambda l: -CONFIDENCE_RANK.get(l.confidence, 0))
    table = Table(box=box.SIMPLE_HEAD, show_lines=False, expand=True)
    table.add_column("CONFIDENCE", width=16)
    table.add_column("KIND", width=18)
    table.add_column("VALUE", width=22)
    table.add_column("ADDRESS/ACTIVITY", overflow="fold")
    table.add_column("SOURCE", overflow="fold")
    for l in ranked:
        style = _CONF_STYLE.get(l.confidence, "white")
        detail_parts: list[str] = []
        if l.address:
            detail_parts.append(l.address)
        for k in ("lamports", "wei", "nonce", "signatures"):
            if k in l.activity:
                detail_parts.append(f"{k}={l.activity[k]}")
        if l.notes:
            detail_parts.append(f"({l.notes[:120]})")
        table.add_row(
            f"[{style}]{l.confidence}[/]", l.kind, l.value_preview,
            "  ".join(detail_parts), l.source,
        )
    console.print(table)
    summary = {c: 0 for c in CONFIDENCE_RANK}
    for l in leaks:
        summary[l.confidence] = summary.get(l.confidence, 0) + 1
    console.print(
        "  ".join(
            f"[{_CONF_STYLE[c]}]{c}={summary.get(c, 0)}[/]"
            for c in ("active_on_chain", "api_confirmed", "crypto_valid",
                      "test_vector", "pattern")
        )
    )



def parse_args(argv=None):
    p = argparse.ArgumentParser(
        prog="keyhunter",
        description="KeyHunter — validated crypto-key leak detection.",
    )
    p.add_argument("targets", nargs="*")
    p.add_argument("-f", "--targets-file", type=Path)
    p.add_argument(
        "--wayback", action="store_true",
        help="Also scan historical bundles via archive.org.",
    )
    p.add_argument("--wayback-limit", type=int, default=10)
    p.add_argument(
        "--no-onchain", action="store_true",
        help="Skip Solana/EVM balance and activity checks.",
    )
    p.add_argument(
        "--probe-apikeys", action="store_true",
        help="Actively probe provider APIs to confirm keys are live.",
    )
    p.add_argument("--sol-rpc", default=DEFAULT_SOL_RPC)
    p.add_argument("--eth-rpc", default=DEFAULT_ETH_RPC)
    p.add_argument("-c", "--concurrency", type=int, default=20)
    p.add_argument("-t", "--timeout", type=float, default=20.0)
    p.add_argument("--json", type=Path, help="Write findings to JSON at this path.")
    p.add_argument(
        "--fail-on",
        choices=("any", "crypto", "active", "none"),
        default="active",
        help="Exit code 1 when a leak at or above this confidence exists.",
    )
    return p.parse_args(argv)


def _normalize(t: str) -> str:
    t = t.strip()
    if not t.startswith(("http://", "https://")):
        t = "https://" + t
    return t.rstrip("/")


def main(argv=None) -> int:
    ns = parse_args(argv)
    targets: list[str] = [_normalize(t) for t in ns.targets if t.strip()]
    if ns.targets_file:
        for line in ns.targets_file.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                targets.append(_normalize(line))
    if not targets:
        print("no targets given", file=sys.stderr)
        return 2

    console = Console()
    console.print(
        f"[cyan]keyhunter[/cyan] :: {len(targets)} target(s) | "
        f"onchain={not ns.no_onchain} apikeys={ns.probe_apikeys} "
        f"wayback={ns.wayback}"
    )
    all_leaks: dict[str, list[Leak]] = {}
    for t in targets:
        leaks = asyncio.run(hunt(
            t,
            include_wayback=ns.wayback,
            wayback_limit=ns.wayback_limit,
            do_onchain=not ns.no_onchain,
            probe_apikeys=ns.probe_apikeys,
            sol_rpc=ns.sol_rpc, eth_rpc=ns.eth_rpc,
            concurrency=ns.concurrency, timeout=ns.timeout,
        ))
        all_leaks[t] = leaks
        _render(console, t, leaks)

    if ns.json:
        ns.json.write_text(json.dumps(
            {t: [l.to_dict() for l in leaks] for t, leaks in all_leaks.items()},
            indent=2, default=str,
        ))
        console.print(f"[cyan]JSON:[/cyan] {ns.json}")

    if ns.fail_on == "none":
        return 0
    threshold = {"any": 1, "crypto": 3, "active": 4}[ns.fail_on]
    for leaks in all_leaks.values():
        for l in leaks:
            if CONFIDENCE_RANK.get(l.confidence, 0) >= threshold:
                return 1
    return 0
