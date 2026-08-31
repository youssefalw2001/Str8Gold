"""omen orchestrator — runs the full audit against a single contract."""
from __future__ import annotations

import logging
from typing import Any

import aiohttp

from commonkit.report import Finding, Report, Severity
from omen.bytecode import disassemble
from omen.fetcher import (
    EVM_CHAINS, EvmContract, SolanaAccount,
    fetch_evm_contract, fetch_solana_account, resolve_evm_rpc,
)
from omen.honeypot import probe_live_state
from omen.patterns import detect_erc20_shape, run_all
from omen.registry import Registry, match, selector_fingerprint

log = logging.getLogger("omen.orchestrator")

_SEV = {
    "INFO": Severity.INFO, "LOW": Severity.LOW, "MEDIUM": Severity.MEDIUM,
    "HIGH": Severity.HIGH, "CRITICAL": Severity.CRITICAL,
}


async def audit_evm(
    session: aiohttp.ClientSession, address: str, chain: str,
    *, rpc_url: str | None = None, registry: Registry | None = None,
) -> Report:
    contract = await fetch_evm_contract(session, address, chain, rpc_url=rpc_url)
    report = Report(tool="omen", target=address)
    report.stats["chain"] = chain
    report.stats["chain_id"] = contract.chain_id
    report.stats["rpc_url"] = contract.rpc_url
    report.stats["bytecode_length"] = len(contract.bytecode_bytes)
    report.stats["is_deployed"] = contract.is_deployed

    if not contract.is_deployed:
        report.add(Finding(
            tool="omen", module="fetch",
            severity=Severity.INFO, target=address,
            title=(f"Address is not a deployed contract on {chain} "
                   f"(eth_getCode returned empty)"),
            evidence={"chain": chain, "address": address},
            remediation="Verify the address and chain. EOAs return 0x from eth_getCode.",
        ))
        return report

    disc = disassemble(contract.bytecode_bytes)
    fp = selector_fingerprint(disc.selectors)
    report.stats["selector_fingerprint"] = fp
    report.stats["selector_count"] = len(disc.selectors)
    report.stats["is_probably_erc20"] = detect_erc20_shape(disc)

    # 1. Registry match
    if registry is not None:
        try:
            hits = match(registry, disc.selectors)
            for fam in hits:
                report.add(Finding(
                    tool="omen", module="registry",
                    severity=_SEV.get(fam.severity, Severity.HIGH),
                    target=address,
                    title=f"Bytecode fingerprint matches known rug family: {fam.family}",
                    evidence={
                        "family": fam.family, "notes": fam.notes,
                        "matched_fingerprint": fam.selector_fingerprint,
                        "computed_fingerprint": fp,
                        "must_have_present": fam.must_have_selectors,
                    },
                    remediation=(
                        "This contract's selector shape matches a rug template "
                        "in the operator-supplied registry. Treat holdings as "
                        "compromised until manually confirmed."
                    ),
                ))
        except Exception as e:
            log.warning("registry match failed for %s: %s", address, e)
            report.stats["registry_error"] = str(e)

    # 2. Static pattern detectors
    try:
        for hit in run_all(disc):
            report.add(Finding(
                tool="omen", module=f"pattern.{hit.name}",
                severity=_SEV.get(hit.severity, Severity.MEDIUM),
                target=address,
                title=hit.description.split(".")[0][:120],
                evidence={
                    **hit.evidence,
                    "fp_risk": hit.fp_risk,
                },
                remediation=(
                    "Pattern detector flagged the bytecode. Cross-reference "
                    "with the live ownership state (below) and confirm the "
                    "protocol's public docs before treating as malicious. "
                    "Some patterns fire on legitimate contracts."
                ),
            ))
    except Exception as e:
        log.warning("pattern detectors failed for %s: %s", address, e)
        report.stats["pattern_error"] = str(e)

    # 3. Live state probes
    try:
        state = await probe_live_state(session, contract.rpc_url, address)
        report.stats["live_state"] = {
            "owner": state.owner,
            "ownership_renounced": state.ownership_renounced,
            "is_paused": state.is_paused,
            "name": state.name,
            "symbol": state.symbol,
            "decimals": state.decimals,
            "total_supply": state.total_supply,
            "transfer_dry_run_reverted": state.transfer_dry_run_reverted,
            "transfer_dry_run_note": state.transfer_dry_run_note,
            "errors": state.errors,
        }

        if state.is_paused is True:
            report.add(Finding(
                tool="omen", module="live.paused",
                severity=Severity.CRITICAL, target=address,
                title=(
                    f"Contract is CURRENTLY paused "
                    f"({state.name or ''} {state.symbol or ''})"
                ),
                evidence={"is_paused": True, "owner": state.owner},
                remediation="Do not interact until unpause is verified by a trusted admin.",
            ))

        if state.owner and not state.ownership_renounced:
            report.add(Finding(
                tool="omen", module="live.owner",
                severity=Severity.MEDIUM, target=address,
                title=f"Ownership NOT renounced (owner = {state.owner})",
                evidence={
                    "owner": state.owner,
                    "renounced": False,
                    "name": state.name, "symbol": state.symbol,
                },
                remediation=(
                    "Owner retains privileged functions (mint, pause, fee "
                    "adjustment). Verify the owner is a multisig / timelock "
                    "with published signers, not an EOA."
                ),
            ))

        if state.transfer_dry_run_note.startswith("SUSPICIOUS"):
            report.add(Finding(
                tool="omen", module="live.transfer_probe",
                severity=Severity.HIGH, target=address,
                title="transfer() dry-run reverted with a non-standard reason",
                evidence={"note": state.transfer_dry_run_note},
                remediation=(
                    "The transfer() function rejects with an unusual reason. "
                    "Compare against a fresh wallet holding a small balance "
                    "on a testnet fork to confirm the revert is behavior-based, "
                    "not balance-based."
                ),
            ))
    except Exception as e:
        log.warning("live state probe failed for %s: %s", address, e)
        report.stats["live_state_error"] = str(e)

    # Composite verdict
    report.stats["verdict"] = _verdict(report)
    return report


async def audit_solana(
    session: aiohttp.ClientSession, address: str,
    *, rpc_url: str | None = None,
) -> Report:
    from omen.fetcher import SOLANA_RPC
    from omen.solana_probes import run_solana_probes

    report = Report(tool="omen", target=address)
    report.stats["chain"] = "solana"

    try:
        account = await fetch_solana_account(
            session, address, rpc_url=rpc_url or SOLANA_RPC,
        )
    except Exception as e:
        log.warning("solana fetch failed for %s: %s", address, e)
        report.stats["fetch_error"] = str(e)
        report.stats["verdict"] = "ERROR"
        return report

    report.stats["account"] = {
        "exists": account.exists,
        "executable": account.executable,
        "owner_program": account.owner_program,
        "lamports": account.lamports,
        "data_len": account.data_len,
        "upgrade_authority": account.upgrade_authority,
        "mint_authority": account.mint_authority,
        "freeze_authority": account.freeze_authority,
    }
    if not account.exists:
        report.add(Finding(
            tool="omen", module="solana.fetch",
            severity=Severity.INFO, target=address,
            title="Solana account does not exist",
        ))
        report.stats["verdict"] = "NOT_FOUND"
        return report

    # Core authority checks (always run — cheap, no extra RPC)
    if account.mint_authority:
        report.add(Finding(
            tool="omen", module="solana.mint_authority",
            severity=Severity.HIGH, target=address,
            title=f"SPL mint has ACTIVE mint authority: {account.mint_authority}",
            evidence={"authority": account.mint_authority},
            remediation=(
                "Active mint authority can inflate supply at will. "
                "For trustless tokens it must be set to None."
            ),
        ))

    if account.freeze_authority:
        report.add(Finding(
            tool="omen", module="solana.freeze_authority",
            severity=Severity.HIGH, target=address,
            title=f"SPL token has ACTIVE freeze authority: {account.freeze_authority}",
            evidence={"authority": account.freeze_authority},
            remediation=(
                "Active freeze authority can freeze any token account. "
                "Should be revoked for trustless tokens."
            ),
        ))

    if account.executable and account.upgrade_authority:
        sev = Severity.HIGH if account.upgrade_authority != "check_program_data_account" else Severity.MEDIUM
        report.add(Finding(
            tool="omen", module="solana.upgrade_authority",
            severity=sev, target=address,
            title=f"BPF program is UPGRADEABLE (authority: {account.upgrade_authority})",
            evidence={"authority_state": account.upgrade_authority},
            remediation=(
                "Program can be replaced by the upgrade authority. "
                "Ensure the authority is a multisig or has been revoked."
            ),
        ))

    # Extended probes — each wrapped in its own try/except
    try:
        await run_solana_probes(
            session, address, account, report,
            rpc_url=rpc_url or SOLANA_RPC,
        )
    except Exception as e:
        log.warning("solana extended probes failed for %s: %s", address, e)
        report.stats["extended_probe_error"] = str(e)

    report.stats["verdict"] = _verdict(report)
    return report


def _verdict(report: Report) -> str:
    counts = report.by_severity()
    if counts.get("CRITICAL", 0) > 0:
        return "LIKELY_RUG"
    if counts.get("HIGH", 0) >= 2:
        return "SUSPICIOUS"
    if counts.get("HIGH", 0) == 1:
        return "REVIEW_REQUIRED"
    if counts.get("MEDIUM", 0) >= 2:
        return "CAUTION"
    return "CLEAN"
