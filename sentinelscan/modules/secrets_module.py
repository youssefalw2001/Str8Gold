"""Secret and credential detection across harvested assets."""
from __future__ import annotations

from typing import Any

from ..config import SECRET_PATTERNS
from ..findings import Finding, FindingBucket, Severity


# Well-known Solana program IDs and system accounts — filter to reduce noise
# on base58 pubkey matches.
_KNOWN_SOLANA_PUBKEYS = frozenset({
    "11111111111111111111111111111111",
    "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
    "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL",
    "So11111111111111111111111111111111111111112",
    "ComputeBudget111111111111111111111111111111",
    "SysvarRent111111111111111111111111111111111",
})


def _is_probably_secret(kind: str, value: str) -> bool:
    if kind == "solana_private_key_base58":
        if value in _KNOWN_SOLANA_PUBKEYS:
            return False
        return 86 <= len(value) <= 89
    if kind == "ethereum_private_key":
        stripped = value[2:]
        if stripped == "0" * 64 or len(set(stripped.lower())) < 4:
            return False
        return True
    if kind == "bip39_mnemonic_hint":
        words = value.split()
        return len(words) in (12, 15, 18, 21, 24)
    if kind == "solana_keypair_array":
        # Verify all values are within valid byte range
        try:
            nums = [int(x.strip()) for x in value.strip("[]").split(",")]
        except ValueError:
            return False
        return all(0 <= n <= 255 for n in nums) and len(nums) == 64
    return True


def _severity_for(kind: str) -> Severity:
    critical = {
        "solana_private_key_base58", "solana_keypair_array",
        "ethereum_private_key", "bip39_mnemonic_hint",
        "private_key_pem", "aws_secret_key",
    }
    high = {
        "helius_api_key_url", "alchemy_api_key", "infura_project_id",
        "quicknode_endpoint", "moralis_api_key", "openai_api_key",
        "stripe_secret_key", "github_token", "sendgrid_api_key",
        "connection_string_postgres", "connection_string_mongo",
        "connection_string_mysql", "connection_string_redis",
        "aws_access_key", "slack_token", "twilio_sid_key",
        "discord_webhook", "google_api_key", "generic_bearer_token",
        "telegram_bot_token",
    }
    if kind in critical:
        return Severity.CRITICAL
    if kind in high:
        return Severity.HIGH
    return Severity.MEDIUM


async def run(target: str, bucket: FindingBucket, assets: dict[str, Any]) -> None:
    seen: set[tuple[str, str]] = set()
    for asset_url, content in assets.get("text", {}).items():
        if not isinstance(content, str):
            continue
        for kind, pattern in SECRET_PATTERNS.items():
            for match in pattern.finditer(content):
                value = match.group(0)
                if not _is_probably_secret(kind, value):
                    continue
                key = (kind, value[:24])
                if key in seen:
                    continue
                seen.add(key)
                start = max(0, match.start() - 60)
                end = min(len(content), match.end() + 60)
                context = content[start:end].replace("\n", " ").replace("\r", " ")
                bucket.add(Finding(
                    module="secrets",
                    severity=_severity_for(kind),
                    title=f"Exposed secret: {kind}",
                    target=asset_url,
                    detail=(
                        f"Pattern `{kind}` matched in a client-shipped asset. "
                        "Anything reachable from the browser is public."
                    ),
                    evidence=context,
                    remediation=(
                        "Rotate the credential immediately, remove it from the client "
                        "bundle, and move to a server-side proxy or short-lived signed "
                        "tokens if the key must be reachable from the browser."
                    ),
                ))
