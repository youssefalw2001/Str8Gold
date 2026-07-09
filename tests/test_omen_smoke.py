"""omen smoke tests — hermetic, no live RPC.

Bytecode is constructed inline to exercise every pattern detector. RPC
tests are covered by exercising the fetcher's URL resolution and error
paths without actually hitting the network.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from omen import bytecode, patterns, registry
from omen.fetcher import EVM_CHAINS, resolve_evm_rpc


# --- bytecode disassembly -------------------------------------------------

def test_disassemble_empty_bytecode():
    d = bytecode.disassemble(b"")
    assert d.length == 0
    assert d.instructions == []
    assert d.selectors == []


def test_disassemble_extracts_selector_pattern():
    # PUSH4 0x40c10f19 EQ PUSH2 0x0042 JUMPI
    code = bytes.fromhex("63" + "40c10f19" + "14" + "610042" + "57")
    d = bytecode.disassemble(code)
    assert "40c10f19" in d.selectors


def test_disassemble_extracts_multiple_selectors_sorted_deduped():
    # Two selectors with the pattern
    selA = "40c10f19"       # mint(address,uint256)
    selB = "a9059cbb"       # transfer(address,uint256)
    code = bytes.fromhex(
        "63" + selA + "14" + "610010" + "57" +
        "63" + selB + "14" + "610020" + "57" +
        "63" + selA + "14" + "610030" + "57"        # duplicate
    )
    d = bytecode.disassemble(code)
    assert d.selectors == sorted({selA, selB})


def test_disassemble_push20_captured_as_address():
    addr_hex = "7a250d5630b4cf539739df2c5dacb4c659f2488d"    # UniswapV2
    code = bytes.fromhex("73" + addr_hex)                    # PUSH20 <addr>
    d = bytecode.disassemble(code)
    assert addr_hex in d.push20_addresses


def test_disassemble_push32_captured():
    slot = "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
    code = bytes.fromhex("7f" + slot)                        # PUSH32 <slot>
    d = bytecode.disassemble(code)
    assert slot in d.push32_constants


def test_disassemble_detects_delegatecall():
    code = bytes.fromhex("f4")
    d = bytecode.disassemble(code)
    assert d.has_delegatecall


def test_disassemble_detects_selfdestruct():
    code = bytes.fromhex("ff")
    d = bytecode.disassemble(code)
    assert d.has_selfdestruct


def test_disassemble_detects_create2():
    code = bytes.fromhex("f5")
    d = bytecode.disassemble(code)
    assert d.has_create2


def test_disassemble_jumpdests_recorded():
    # JUMPDEST at pc=0, then STOP
    code = bytes.fromhex("5b" + "00")
    d = bytecode.disassemble(code)
    assert 0 in d.jumpdests


def test_disassemble_render_short_produces_string():
    code = bytes.fromhex("60ff" + "6001")
    d = bytecode.disassemble(code)
    rendered = bytecode.render_short(d)
    assert "PUSH1" in rendered


# --- pattern detectors ----------------------------------------------------

def _build_disc(selectors: list[str] = None, push20: list[str] = None,
                push32: list[str] = None, delegatecall: bool = False,
                selfdestruct: bool = False,
                caller_count: int = 0) -> bytecode.Disassembly:
    d = bytecode.Disassembly(length=1)
    d.selectors = sorted(set(selectors or []))
    d.push20_addresses = list(push20 or [])
    d.push32_constants = list(push32 or [])
    d.has_delegatecall = delegatecall
    d.has_selfdestruct = selfdestruct
    if caller_count:
        d.opcode_histogram["CALLER"] = caller_count
    return d


def test_pattern_detect_hidden_mint_fires():
    d = _build_disc(selectors=[patterns.SEL["mint(address,uint256)"],
                                 patterns.SEL["owner()"]])
    hit = patterns.detect_hidden_mint(d)
    assert hit is not None
    assert hit.severity == "HIGH"
    assert "mint" in hit.name


def test_pattern_detect_hidden_mint_absent_on_no_mint():
    d = _build_disc(selectors=[patterns.SEL["transfer(address,uint256)"]])
    assert patterns.detect_hidden_mint(d) is None


def test_pattern_detect_blacklist_fires():
    d = _build_disc(selectors=[patterns.SEL["blacklist(address)"]])
    hit = patterns.detect_blacklist(d)
    assert hit is not None
    assert hit.severity == "HIGH"


def test_pattern_detect_pause_switch_requires_both():
    d = _build_disc(selectors=[patterns.SEL["pause()"]])
    assert patterns.detect_pause_switch(d) is None
    d2 = _build_disc(selectors=[patterns.SEL["pause()"], patterns.SEL["paused()"]])
    hit = patterns.detect_pause_switch(d2)
    assert hit is not None
    assert hit.severity == "MEDIUM"


def test_pattern_detect_selling_disable_needs_router_and_caller_ops():
    router_addr = "7a250d5630b4cf539739df2c5dacb4c659f2488d"
    # Just the router without CALLER ops — should not fire
    d1 = _build_disc(push20=[router_addr], caller_count=1)
    assert patterns.detect_selling_disable(d1) is None
    # Router + enough CALLER ops
    d2 = _build_disc(push20=[router_addr], caller_count=5)
    hit = patterns.detect_selling_disable(d2)
    assert hit is not None


def test_pattern_detect_upgradeable_proxy_delegatecall_plus_eip1967():
    slot = "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
    d = _build_disc(push32=[slot], delegatecall=True)
    hit = patterns.detect_upgradeable_proxy(d)
    assert hit is not None
    assert "delegatecall_present" in hit.evidence


def test_pattern_detect_upgradeable_proxy_no_delegatecall_absent():
    slot = "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
    d = _build_disc(push32=[slot], delegatecall=False)
    assert patterns.detect_upgradeable_proxy(d) is None


def test_pattern_detect_emergency_drain_on_token():
    d = _build_disc(selectors=[
        patterns.SEL["withdraw()"],
        patterns.SEL["transfer(address,uint256)"],
        patterns.SEL["balanceOf(address)"],
    ])
    hit = patterns.detect_emergency_drain(d)
    assert hit is not None
    assert hit.severity == "HIGH"
    assert hit.evidence["is_token_contract"] is True


def test_pattern_detect_emergency_drain_on_vault_is_low():
    d = _build_disc(selectors=[patterns.SEL["withdraw(uint256)"]])
    hit = patterns.detect_emergency_drain(d)
    assert hit is not None
    assert hit.severity == "LOW"


def test_pattern_detect_selfdestruct():
    d = _build_disc(selfdestruct=True)
    hit = patterns.detect_selfdestruct(d)
    assert hit is not None
    assert hit.severity == "HIGH"


def test_pattern_detect_admin_selectors_tax_setters():
    d = _build_disc(selectors=[
        patterns.SEL["setBuyTax(uint256)"],
        patterns.SEL["setSellTax(uint256)"],
    ])
    hit = patterns.detect_admin_selectors(d)
    assert hit is not None
    assert hit.severity == "MEDIUM"


def test_pattern_detect_erc20_shape_true():
    d = _build_disc(selectors=[
        patterns.SEL["totalSupply()"], patterns.SEL["balanceOf(address)"],
        patterns.SEL["transfer(address,uint256)"], patterns.SEL["approve(address,uint256)"],
    ])
    assert patterns.detect_erc20_shape(d)


def test_pattern_detect_erc20_shape_false_on_non_token():
    d = _build_disc(selectors=[patterns.SEL["mint(address,uint256)"]])
    assert not patterns.detect_erc20_shape(d)


def test_pattern_run_all_returns_all_hits():
    d = _build_disc(
        selectors=[
            patterns.SEL["mint(address,uint256)"],
            patterns.SEL["blacklist(address)"],
            patterns.SEL["pause()"], patterns.SEL["paused()"],
        ],
        selfdestruct=True,
    )
    hits = patterns.run_all(d)
    names = {h.name for h in hits}
    assert "hidden_mint" in names
    assert "transfer_blocklist" in names
    assert "pause_switch" in names
    assert "selfdestruct_present" in names


# --- registry -------------------------------------------------------------

def test_registry_fingerprint_is_order_independent():
    a = registry.selector_fingerprint(["a9059cbb", "40c10f19", "23b872dd"])
    b = registry.selector_fingerprint(["23b872dd", "40c10f19", "a9059cbb"])
    assert a == b


def test_registry_load_missing_path(tmp_path):
    reg = registry.load(tmp_path / "does-not-exist.json")
    assert reg.families == []


def test_registry_load_and_match_fingerprint(tmp_path):
    selectors = ["40c10f19", "f2fde38b", "a9059cbb"]
    fp = registry.selector_fingerprint(selectors)
    registry_file = tmp_path / "rugs.json"
    registry_file.write_text(json.dumps({
        "version": 1,
        "families": [{
            "family": "TestRugTemplate",
            "notes": "for unit test",
            "selector_fingerprint": fp,
            "severity": "CRITICAL",
        }],
    }))
    reg = registry.load(registry_file)
    hits = registry.match(reg, selectors)
    assert len(hits) == 1
    assert hits[0].family == "TestRugTemplate"


def test_registry_heuristic_match_via_must_have(tmp_path):
    registry_file = tmp_path / "rugs.json"
    registry_file.write_text(json.dumps({
        "version": 1,
        "families": [{
            "family": "MintPlusOwner",
            "must_have_selectors": ["40c10f19", "8da5cb5b"],
            "min_selectors": 2,
            "severity": "HIGH",
        }],
    }))
    reg = registry.load(registry_file)
    hits = registry.match(reg, ["40c10f19", "8da5cb5b", "a9059cbb"])
    assert len(hits) == 1


def test_registry_must_not_have_filters_out(tmp_path):
    registry_file = tmp_path / "rugs.json"
    registry_file.write_text(json.dumps({
        "version": 1,
        "families": [{
            "family": "NoRenounce",
            "must_have_selectors": ["40c10f19"],
            "must_not_have_selectors": ["715018a6"],   # renounceOwnership
            "min_selectors": 1,
            "severity": "HIGH",
        }],
    }))
    reg = registry.load(registry_file)
    # With renounceOwnership present -> should NOT match
    hits = registry.match(reg, ["40c10f19", "715018a6"])
    assert hits == []


# --- fetcher URL resolution -----------------------------------------------

def test_fetcher_resolve_evm_rpc_defaults():
    chain_id, url = resolve_evm_rpc("ethereum")
    assert chain_id == 1
    assert url.startswith("http")


def test_fetcher_resolve_evm_rpc_override():
    _, url = resolve_evm_rpc("bsc", override_url="https://custom.example/rpc")
    assert url == "https://custom.example/rpc"


def test_fetcher_resolve_evm_rpc_unknown_chain_raises():
    with pytest.raises(ValueError):
        resolve_evm_rpc("not-a-real-chain")


def test_fetcher_evm_chains_covers_ten_networks():
    assert len(EVM_CHAINS) >= 10
    for name in ("ethereum", "bsc", "polygon", "arbitrum", "optimism", "base"):
        assert name in EVM_CHAINS


# --- CLI ------------------------------------------------------------------

def test_omen_cli_parser_requires_address_and_chain():
    from omen.cli import build_parser
    parser = build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args([])
    with pytest.raises(SystemExit):
        parser.parse_args(["--address", "0xdead"])


def test_omen_cli_parser_accepts_registry():
    from omen.cli import build_parser
    parser = build_parser()
    args = parser.parse_args([
        "--address", "0x0000000000000000000000000000000000000000",
        "--chain", "ethereum", "--registry", "/tmp/x.json",
    ])
    assert args.chain == "ethereum"
    assert args.registry == "/tmp/x.json"
