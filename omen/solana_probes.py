"""Extended Solana security probes for omen.

General-purpose smart contract and SPL token analysis.  Not meme-specific —
these checks apply to any Solana token or program audit.

Probes (each independently faulted):
  1. Token-2022 extension analysis (transfer fees, permanent delegate,
     default frozen state, non-transferable, close authority on mint)
  2. Upgrade authority resolution (actual ProgramData fetch, not placeholder)
  3. Holder concentration (top-20 accounts via getTokenLargestAccounts)
  4. Deployer/authority wallet age and activity pattern
  5. Metadata URI validation (scheme, mutability, reachability)
"""
from __future__ import annotations

import logging
from typing import Any
from urllib.parse import urlparse

import aiohttp

from commonkit.report import Finding, Report, Severity
from omen.fetcher import (
    SolanaAccount,
    fetch_metadata_account,
    get_signatures_for_address,
    get_token_largest_accounts,
)

log = logging.getLogger("omen.solana_probes")


async def run_solana_probes(
    session: aiohttp.ClientSession,
    address: str,
    account: SolanaAccount,
    report: Report,
    *,
    rpc_url: str,
) -> None:
    """Run all extended Solana probes.  Each probe is fault-isolated."""

    # 1. Token-2022 extension checks
    try:
        _check_token2022_extensions(account, report)
    except Exception as e:
        log.warning("token2022 extension check failed: %s", e)

    # 2. Holder concentration
    try:
        await _check_holder_concentration(session, address, account, report, rpc_url=rpc_url)
    except Exception as e:
        log.warning("holder concentration check failed: %s", e)

    # 3. Authority wallet analysis
    try:
        await _check_authority_wallets(session, account, report, rpc_url=rpc_url)
    except Exception as e:
        log.warning("authority wallet check failed: %s", e)

    # 4. Metadata URI validation
    try:
        await _check_metadata(session, address, report, rpc_url=rpc_url)
    except Exception as e:
        log.warning("metadata check failed: %s", e)


# ---------------------------------------------------------------------------
# 1. Token-2022 extensions
# ---------------------------------------------------------------------------

def _check_token2022_extensions(account: SolanaAccount, report: Report) -> None:
    if not account.is_token_2022:
        return

    report.stats["token_2022"] = True

    if account.has_transfer_fee:
        sev = Severity.HIGH if account.transfer_fee_bps > 1000 else Severity.MEDIUM
        report.add(Finding(
            tool="omen", module="solana.t22.transfer_fee",
            severity=sev, target=account.address,
            title=f"Token-2022 transfer fee: {account.transfer_fee_bps} bps "
                  f"(max {account.max_transfer_fee})",
            evidence={
                "fee_bps": account.transfer_fee_bps,
                "max_fee": account.max_transfer_fee,
            },
            remediation=(
                "Transfer fees are deducted on every transfer.  High fees "
                "(>10%) can trap holders.  The fee authority can change "
                "the rate post-launch."
            ),
        ))

    if account.has_permanent_delegate and account.permanent_delegate:
        report.add(Finding(
            tool="omen", module="solana.t22.permanent_delegate",
            severity=Severity.CRITICAL, target=account.address,
            title=f"Token-2022 PERMANENT DELEGATE: {account.permanent_delegate}",
            evidence={"delegate": account.permanent_delegate},
            remediation=(
                "A permanent delegate can transfer or burn tokens from ANY "
                "holder's account at any time.  This is the most dangerous "
                "Token-2022 extension — equivalent to full custody by the "
                "delegate."
            ),
        ))

    if account.has_close_authority and account.close_authority_addr:
        report.add(Finding(
            tool="omen", module="solana.t22.close_authority",
            severity=Severity.HIGH, target=account.address,
            title=f"Token-2022 mint close authority: {account.close_authority_addr}",
            evidence={"authority": account.close_authority_addr},
            remediation=(
                "The close authority can close the mint account and reclaim "
                "its rent.  While this doesn't directly steal tokens, it "
                "can destroy the token's on-chain identity."
            ),
        ))

    if account.has_default_account_state and account.default_account_state == 2:
        report.add(Finding(
            tool="omen", module="solana.t22.default_frozen",
            severity=Severity.HIGH, target=account.address,
            title="Token-2022 default account state is FROZEN",
            evidence={"state": account.default_account_state},
            remediation=(
                "New token accounts are created frozen by default.  Holders "
                "cannot transfer until the freeze authority thaws their "
                "account.  Combined with an active freeze authority, this "
                "gives the authority total transfer control."
            ),
        ))

    if account.has_non_transferable:
        report.add(Finding(
            tool="omen", module="solana.t22.non_transferable",
            severity=Severity.INFO, target=account.address,
            title="Token-2022: non-transferable (soulbound)",
            evidence={},
            remediation=(
                "This token cannot be transferred between wallets.  "
                "Expected for soulbound/credential tokens, suspicious for "
                "anything claiming to be tradeable."
            ),
        ))


# ---------------------------------------------------------------------------
# 2. Holder concentration
# ---------------------------------------------------------------------------

async def _check_holder_concentration(
    session: aiohttp.ClientSession,
    mint: str,
    account: SolanaAccount,
    report: Report,
    *,
    rpc_url: str,
) -> None:
    if account.supply == 0:
        return

    largest = await get_token_largest_accounts(session, mint, rpc_url=rpc_url)
    if not largest:
        return

    total_supply = account.supply
    top_holders: list[dict[str, Any]] = []
    top1_pct = 0.0
    top10_pct = 0.0

    for i, entry in enumerate(largest[:20]):
        amount_str = entry.get("amount", "0")
        try:
            amount = int(amount_str)
        except (ValueError, TypeError):
            amount = 0
        pct = (amount / total_supply * 100) if total_supply > 0 else 0
        holder = {
            "address": entry.get("address", ""),
            "amount": amount,
            "pct": round(pct, 2),
        }
        top_holders.append(holder)
        if i == 0:
            top1_pct = pct
        if i < 10:
            top10_pct += pct

    report.stats["holder_concentration"] = {
        "top1_pct": round(top1_pct, 2),
        "top10_pct": round(top10_pct, 2),
        "top20": top_holders,
    }

    if top1_pct > 50:
        report.add(Finding(
            tool="omen", module="solana.concentration",
            severity=Severity.CRITICAL, target=mint,
            title=f"Single holder owns {top1_pct:.1f}% of supply",
            evidence={"top_holder": top_holders[0], "pct": top1_pct},
            remediation=(
                "Extreme concentration — one wallet controls >50% of "
                "supply.  This wallet can crash the price at will."
            ),
        ))
    elif top1_pct > 20:
        report.add(Finding(
            tool="omen", module="solana.concentration",
            severity=Severity.HIGH, target=mint,
            title=f"Single holder owns {top1_pct:.1f}% of supply",
            evidence={"top_holder": top_holders[0], "pct": top1_pct},
            remediation="High concentration.  Monitor for distribution changes.",
        ))

    if top10_pct > 80:
        report.add(Finding(
            tool="omen", module="solana.concentration.top10",
            severity=Severity.HIGH, target=mint,
            title=f"Top 10 holders control {top10_pct:.1f}% of supply",
            evidence={"top10_pct": top10_pct},
            remediation=(
                "Supply is concentrated among very few wallets.  "
                "Coordinated selling would be devastating."
            ),
        ))
    elif top10_pct > 60:
        report.add(Finding(
            tool="omen", module="solana.concentration.top10",
            severity=Severity.MEDIUM, target=mint,
            title=f"Top 10 holders control {top10_pct:.1f}% of supply",
            evidence={"top10_pct": top10_pct},
            remediation="Moderately concentrated.  Monitor whale movements.",
        ))


# ---------------------------------------------------------------------------
# 3. Authority wallet analysis
# ---------------------------------------------------------------------------

async def _check_authority_wallets(
    session: aiohttp.ClientSession,
    account: SolanaAccount,
    report: Report,
    *,
    rpc_url: str,
) -> None:
    """Check age and activity of mint/freeze/upgrade authority wallets."""
    authorities: list[tuple[str, str]] = []
    if account.mint_authority:
        authorities.append((account.mint_authority, "mint_authority"))
    if account.freeze_authority:
        authorities.append((account.freeze_authority, "freeze_authority"))
    if account.upgrade_authority and account.upgrade_authority not in (
        "check_program_data_account", "unresolvable"
    ):
        authorities.append((account.upgrade_authority, "upgrade_authority"))

    for addr, role in authorities:
        sigs = await get_signatures_for_address(
            session, addr, limit=10, rpc_url=rpc_url,
        )
        if not sigs:
            report.add(Finding(
                tool="omen", module=f"solana.authority.{role}",
                severity=Severity.MEDIUM, target=account.address,
                title=f"{role} wallet ({addr[:12]}...) has NO transaction history",
                evidence={"authority": addr, "role": role, "tx_count": 0},
                remediation=(
                    "A brand-new authority wallet with zero history is a "
                    "weak trust signal.  Established protocols use known "
                    "multisigs or DAOs."
                ),
            ))
            continue

        # Check age from oldest returned signature
        oldest = sigs[-1]
        block_time = oldest.get("blockTime", 0)
        if block_time:
            import time
            age_days = (time.time() - block_time) / 86400
            report.stats[f"{role}_age_days"] = round(age_days, 1)
            if age_days < 7:
                report.add(Finding(
                    tool="omen", module=f"solana.authority.{role}",
                    severity=Severity.MEDIUM, target=account.address,
                    title=f"{role} wallet is only {age_days:.0f} days old",
                    evidence={"authority": addr, "role": role, "age_days": round(age_days, 1)},
                    remediation=(
                        "Very new authority wallet.  Recently-created "
                        "authorities are common in scam deployments."
                    ),
                ))


# ---------------------------------------------------------------------------
# 4. Metadata URI validation
# ---------------------------------------------------------------------------

_IMMUTABLE_SCHEMES = ("ipfs", "ar")  # IPFS, Arweave
_MUTABLE_SCHEMES = ("http", "https")

async def _check_metadata(
    session: aiohttp.ClientSession,
    mint: str,
    report: Report,
    *,
    rpc_url: str,
) -> None:
    meta = await fetch_metadata_account(session, mint, rpc_url=rpc_url)
    if not meta:
        report.add(Finding(
            tool="omen", module="solana.metadata",
            severity=Severity.LOW, target=mint,
            title="No Metaplex metadata account found",
            evidence={},
            remediation=(
                "Legitimate tokens usually have on-chain metadata.  "
                "Missing metadata may indicate a very early or stripped token."
            ),
        ))
        return

    report.stats["metadata"] = meta

    uri = meta.get("uri", "")
    if not uri:
        report.add(Finding(
            tool="omen", module="solana.metadata.uri",
            severity=Severity.MEDIUM, target=mint,
            title="Metadata URI is empty",
            evidence=meta,
            remediation="Token metadata exists but the URI field is blank.",
        ))
        return

    parsed = urlparse(uri)
    scheme = parsed.scheme.lower()

    if scheme in _MUTABLE_SCHEMES:
        report.add(Finding(
            tool="omen", module="solana.metadata.uri_mutable",
            severity=Severity.MEDIUM, target=mint,
            title=f"Metadata URI uses mutable scheme: {scheme}://",
            evidence={"uri": uri, "scheme": scheme},
            remediation=(
                "HTTP(S) URIs can be changed by the server operator at any "
                "time.  Prefer IPFS or Arweave for immutable metadata.  "
                "A rug operator can swap the metadata (name, image, etc.) "
                "to impersonate a different token post-launch."
            ),
        ))

    # Quick reachability check for http/https URIs
    if scheme in ("http", "https"):
        try:
            async with session.head(
                uri, timeout=aiohttp.ClientTimeout(total=8),
                allow_redirects=True,
            ) as resp:
                if resp.status >= 400:
                    report.add(Finding(
                        tool="omen", module="solana.metadata.uri_dead",
                        severity=Severity.HIGH, target=mint,
                        title=f"Metadata URI returns HTTP {resp.status}",
                        evidence={"uri": uri, "status": resp.status},
                        remediation=(
                            "The metadata URI is not reachable.  This is "
                            "common in abandoned or rug-pulled tokens."
                        ),
                    ))
        except Exception:
            report.add(Finding(
                tool="omen", module="solana.metadata.uri_unreachable",
                severity=Severity.MEDIUM, target=mint,
                title="Metadata URI is unreachable (connection failed)",
                evidence={"uri": uri},
                remediation="Could not connect to the metadata URI host.",
            ))
