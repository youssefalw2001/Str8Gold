"""Rugpull pattern detectors driven off Disassembly output.

Every detector returns a `PatternHit` with:
  - name / severity / description
  - evidence (opcodes touched, selectors matched, addresses hit)
  - false-positive risk note (some patterns fire on legitimate contracts)

Detectors are heuristic, not proofs. Meant to surface *candidates* for
human review — not to auto-block. That's why omen also runs live
eth_call ownership queries alongside these (orchestrator.py).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from omen.bytecode import Disassembly


# --- Selector reference (first 4 bytes of keccak256(signature)) ---
SEL = {
    # ERC-20 standard
    "totalSupply()": "18160ddd",
    "balanceOf(address)": "70a08231",
    "transfer(address,uint256)": "a9059cbb",
    "transferFrom(address,address,uint256)": "23b872dd",
    "approve(address,uint256)": "095ea7b3",
    "allowance(address,address)": "dd62ed3e",
    # ERC-721
    "safeTransferFrom(address,address,uint256)": "42842e0e",
    "ownerOf(uint256)": "6352211e",
    # Ownership / access control
    "owner()": "8da5cb5b",
    "getOwner()": "893d20e8",
    "admin()": "f851a440",
    "transferOwnership(address)": "f2fde38b",
    "renounceOwnership()": "715018a6",
    # Minting / drainage (rug indicators)
    "mint(address,uint256)": "40c10f19",
    "mint(uint256)": "a0712d68",
    "mint(address)": "449a52f8",
    "_mint(address,uint256)": "94bf804d",     # sometimes exposed
    "burn(uint256)": "42966c68",
    "burnFrom(address,uint256)": "79cc6790",
    # Fees & tax setters
    "setFee(uint256)": "69fe0e2d",
    "setTaxFee(uint256)": "cc1776d3",
    "setBuyTax(uint256)": "b0637d5f",
    "setSellTax(uint256)": "c9567bf9",
    "updateFees(uint256,uint256)": "88f82020",
    "setMaxTransactionAmount(uint256)": "1a8145b1",
    "setMaxWalletAmount(uint256)": "d63cad17",
    # Pause / freeze
    "pause()": "8456cb59",
    "unpause()": "3f4ba83a",
    "paused()": "5c975abb",
    "blacklist(address)": "f9f92be4",
    "removeFromBlacklist(address)": "537df3b6",
    "setBlacklist(address,bool)": "d02f4f4b",
    "isBlacklisted(address)": "fe575a87",
    "setBlocked(address,bool)": "d0e30db0",
    # Emergency withdraw (drainage functions on tokens are a red flag)
    "withdraw()": "3ccfd60b",
    "withdraw(address)": "51cff8d9",
    "withdraw(uint256)": "2e1a7d4d",
    "emergencyWithdraw()": "5312ea8e",
    "rescueTokens(address,uint256)": "cea9d26f",
    "rescueETH()": "a1db9782",
    # Upgradeable proxy
    "upgradeTo(address)": "3659cfe6",
    "upgradeToAndCall(address,bytes)": "4f1ef286",
    "initialize()": "8129fc1c",
    "implementation()": "5c60da1b",
    # Router integration (identifies AMM-aware token contracts)
    "swapExactTokensForTokens(uint256,uint256,address[],address,uint256)": "38ed1739",
    "swapExactETHForTokens(uint256,address[],address,uint256)": "7ff36ab5",
}

# Known DEX router addresses that rug contracts often check against
# (to disable selling: "if caller == router, revert")
DEX_ROUTERS: dict[str, str] = {
    "7a250d5630b4cf539739df2c5dacb4c659f2488d": "UniswapV2Router",
    "e592427a0aece92de3edee1f18e0157c05861564": "UniswapV3Router",
    "68b3465833fb72a70ecdf485e0e4c7bd8665fc45": "UniswapV3Router2",
    "10ed43c718714eb63d5aa57b78b54704e256024e": "PancakeV2Router",
    "13f4ea83d0bd40e75c8222255bc855a974568dd4": "PancakeV3Router",
    "d9e1ce17f2641f24ae83637ab66a2cca9c378b9f": "SushiSwapRouter",
    "60ae616a2155ee3d9a68541ba4544862310933d4": "TraderJoeRouter",
}

# EIP-1967 storage slots (proxy pattern)
EIP1967_IMPL_SLOT = "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
EIP1967_ADMIN_SLOT = "b53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
EIP1967_BEACON_SLOT = "a3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50"


@dataclass
class PatternHit:
    name: str
    severity: str            # "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO"
    description: str
    evidence: dict[str, Any] = field(default_factory=dict)
    fp_risk: str = ""


def _has_selector(disc: Disassembly, sel_hex: str) -> bool:
    return sel_hex.lower() in disc.selectors


def _which_selectors(disc: Disassembly, sels: list[str]) -> list[str]:
    hit = []
    for s in sels:
        if s in disc.selectors:
            hit.append(s)
    return hit


def detect_hidden_mint(disc: Disassembly) -> PatternHit | None:
    mint_sels = [
        SEL["mint(address,uint256)"], SEL["mint(uint256)"],
        SEL["mint(address)"], SEL["_mint(address,uint256)"],
    ]
    hits = _which_selectors(disc, mint_sels)
    if not hits:
        return None
    return PatternHit(
        name="hidden_mint",
        severity="HIGH",
        description=(
            "Contract exposes a mint() function. If the caller is not "
            "cryptographically restricted (e.g. multisig with published "
            "signers), the owner can dilute holders arbitrarily."
        ),
        evidence={
            "mint_selectors_present": hits,
            "has_owner_selector": _has_selector(disc, SEL["owner()"]) or
                                    _has_selector(disc, SEL["getOwner()"]),
            "has_renounce_selector": _has_selector(disc, SEL["renounceOwnership()"]),
        },
        fp_risk=(
            "Some legitimate protocols (staking rewards, wrapped-token "
            "bridges) require mint. Confirm the caller restriction on "
            "the actual mint path before flagging as rug."
        ),
    )


def detect_blacklist(disc: Disassembly) -> PatternHit | None:
    blk_sels = [
        SEL["blacklist(address)"], SEL["setBlacklist(address,bool)"],
        SEL["isBlacklisted(address)"], SEL["setBlocked(address,bool)"],
    ]
    hits = _which_selectors(disc, blk_sels)
    if not hits:
        return None
    return PatternHit(
        name="transfer_blocklist",
        severity="HIGH",
        description=(
            "Contract has blacklist / setBlocked selector(s). Transfers "
            "from blacklisted addresses can be blocked arbitrarily — a "
            "key rug primitive since it lets the deployer freeze holders "
            "before pulling liquidity."
        ),
        evidence={"blocklist_selectors": hits},
        fp_risk=(
            "Some regulated stablecoins (USDC, USDT) have blacklist for "
            "compliance. Judgment call by domain."
        ),
    )


def detect_pause_switch(disc: Disassembly) -> PatternHit | None:
    if _has_selector(disc, SEL["pause()"]) and _has_selector(disc, SEL["paused()"]):
        return PatternHit(
            name="pause_switch",
            severity="MEDIUM",
            description=(
                "Contract has pause()/paused() — transfers can be halted "
                "by the owner. Not a rug per se but is required for one."
            ),
            evidence={
                "pause_present": True,
                "paused_check_present": True,
                "unpause_present": _has_selector(disc, SEL["unpause()"]),
            },
        )
    return None


def detect_selling_disable(disc: Disassembly) -> PatternHit | None:
    """Contract hardcodes a DEX router address AND uses CALLER opcode
    to compare against it — classic 'if caller is router, revert' pattern."""
    routers_in_code = []
    for addr in disc.push20_addresses:
        if addr.lower() in DEX_ROUTERS:
            routers_in_code.append({
                "address": "0x" + addr,
                "name": DEX_ROUTERS[addr.lower()],
            })
    if not routers_in_code:
        return None
    # Additional signal: does the bytecode use CALLER opcode heavily?
    caller_ops = disc.opcode_histogram.get("CALLER", 0)
    if caller_ops < 3:
        return None
    return PatternHit(
        name="selling_disable_surface",
        severity="MEDIUM",
        description=(
            "Contract hardcodes a DEX router address AND references "
            "msg.sender heavily. Pattern is consistent with a 'disable "
            "selling' rug (revert if caller matches the router)."
        ),
        evidence={
            "hardcoded_routers": routers_in_code,
            "caller_opcode_count": caller_ops,
        },
        fp_risk=(
            "Legitimate liquidity-management / anti-bot contracts also "
            "hardcode routers. Cross-check with fee/tax pattern and "
            "ownership state before escalating."
        ),
    )


def detect_upgradeable_proxy(disc: Disassembly) -> PatternHit | None:
    slots_seen = set(disc.push32_constants) & {
        EIP1967_IMPL_SLOT, EIP1967_ADMIN_SLOT, EIP1967_BEACON_SLOT,
    }
    upgrade_sels = _which_selectors(disc, [
        SEL["upgradeTo(address)"], SEL["upgradeToAndCall(address,bytes)"],
    ])
    if not (disc.has_delegatecall and (slots_seen or upgrade_sels)):
        return None
    return PatternHit(
        name="upgradeable_proxy",
        severity="MEDIUM",
        description=(
            "Contract is a delegatecall-based upgradeable proxy. The "
            "current implementation can be swapped out by whoever holds "
            "the admin role — a token that upgrades can be re-armed as "
            "a rug at any moment."
        ),
        evidence={
            "delegatecall_present": True,
            "eip1967_slots_seen": sorted(slots_seen),
            "upgrade_selectors": upgrade_sels,
        },
        fp_risk="Most OpenZeppelin-based protocols use proxies legitimately.",
    )


def detect_emergency_drain(disc: Disassembly) -> PatternHit | None:
    drain_sels = [
        SEL["withdraw()"], SEL["withdraw(address)"], SEL["withdraw(uint256)"],
        SEL["emergencyWithdraw()"], SEL["rescueTokens(address,uint256)"],
        SEL["rescueETH()"],
    ]
    hits = _which_selectors(disc, drain_sels)
    if not hits:
        return None
    # A token contract with a withdraw() function is almost always a rug
    # primitive. On DeFi vaults it's expected. Distinguish by presence
    # of standard ERC-20 methods.
    is_token = _has_selector(disc, SEL["transfer(address,uint256)"]) and \
               _has_selector(disc, SEL["balanceOf(address)"])
    severity = "HIGH" if is_token else "LOW"
    return PatternHit(
        name="emergency_drain",
        severity=severity,
        description=(
            "Contract has withdraw / rescue functions. On a token "
            "contract this is a classic rug primitive (owner can pull "
            "any ETH or ERC-20 the contract holds, including LP tokens)."
        ),
        evidence={
            "drain_selectors": hits,
            "is_token_contract": is_token,
        },
        fp_risk=(
            "Legit for vaults, staking contracts, escrows. On plain "
            "ERC-20 tokens this is nearly always a red flag."
        ),
    )


def detect_selfdestruct(disc: Disassembly) -> PatternHit | None:
    if not disc.has_selfdestruct:
        return None
    return PatternHit(
        name="selfdestruct_present",
        severity="HIGH",
        description=(
            "Contract contains SELFDESTRUCT opcode. Even after the "
            "Dencun EIP-6780 change (selfdestruct only clears balance "
            "if in same tx as creation), presence is a strong signal "
            "of scam-template origin."
        ),
        evidence={"selfdestruct_present": True},
        fp_risk="Rare in modern legit contracts.",
    )


def detect_admin_selectors(disc: Disassembly) -> PatternHit | None:
    fee_setters = _which_selectors(disc, [
        SEL["setFee(uint256)"], SEL["setTaxFee(uint256)"],
        SEL["setBuyTax(uint256)"], SEL["setSellTax(uint256)"],
        SEL["updateFees(uint256,uint256)"],
        SEL["setMaxTransactionAmount(uint256)"],
        SEL["setMaxWalletAmount(uint256)"],
    ])
    if not fee_setters:
        return None
    return PatternHit(
        name="tax_setters",
        severity="MEDIUM",
        description=(
            "Contract has fee / tax setter selectors. Owner can crank "
            "buy/sell tax to arbitrary values after launch — a widely "
            "used soft-rug pattern (100% sell tax = holders can't exit)."
        ),
        evidence={"fee_setter_selectors": fee_setters},
        fp_risk="Common in reflection tokens — not always malicious.",
    )


def detect_erc20_shape(disc: Disassembly) -> bool:
    """Returns True if this looks like an ERC-20 token contract."""
    core = [
        SEL["totalSupply()"], SEL["balanceOf(address)"],
        SEL["transfer(address,uint256)"],
        SEL["transferFrom(address,address,uint256)"],
        SEL["approve(address,uint256)"], SEL["allowance(address,address)"],
    ]
    hits = _which_selectors(disc, core)
    return len(hits) >= 4


ALL_DETECTORS = (
    detect_hidden_mint,
    detect_blacklist,
    detect_pause_switch,
    detect_selling_disable,
    detect_upgradeable_proxy,
    detect_emergency_drain,
    detect_selfdestruct,
    detect_admin_selectors,
)


def run_all(disc: Disassembly) -> list[PatternHit]:
    hits: list[PatternHit] = []
    for det in ALL_DETECTORS:
        h = det(disc)
        if h is not None:
            hits.append(h)
    return hits
