"""Secret and credential detection across harvested assets.

v2.1: context-aware false-positive suppression. Real Web3 bundles are
full of 64-hex strings that are not private keys: chunk hashes, SRI
integrity digests, transaction hashes, Merkle proofs, IPFS CIDv1 in hex,
contract bytecode. Regex alone cannot tell those from a real key. This
module now inspects the surrounding context and applies a hierarchy of
suppressions before elevating a candidate to a Finding.
"""
from __future__ import annotations

import re
from typing import Any

from ..config import SECRET_PATTERNS
from ..findings import Finding, FindingBucket, Severity

# Reuse KeyHunter's curve-constants allowlist so both tools stay in sync.
# Soft import — SentinelScan is packaged separately, and KeyHunter may not be
# installed in some deployments.
try:
    from keyhunter.crypto_check import is_known_curve_constant as _kh_is_curve
except ImportError:  # pragma: no cover — fallback path
    def _kh_is_curve(hex_key: str) -> bool:  # type: ignore[misc]
        return False


# --- Solana pubkeys that show up in every wallet app -----------------------
# These are canonical program IDs / system accounts; they are public by
# definition and never a secret.
_KNOWN_SOLANA_PUBKEYS = frozenset({
    # Core system programs
    "11111111111111111111111111111111",
    "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
    "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL",
    "So11111111111111111111111111111111111111112",
    "ComputeBudget111111111111111111111111111111",
    "SysvarRent111111111111111111111111111111111",
    "SysvarC1ock11111111111111111111111111111111",
    "SysvarS1otHashes111111111111111111111111111",
    "SysvarStakeHistory1111111111111111111111111",
    "SysvarEpochSchedu1e111111111111111111111111",
    "SysvarFees111111111111111111111111111111111",
    "Stake11111111111111111111111111111111111111",
    "Vote111111111111111111111111111111111111111",
    "Config1111111111111111111111111111111111111",
    "BPFLoaderUpgradeab1e11111111111111111111111",
    "BPFLoader2111111111111111111111111111111111",
    "AddressLookupTab1e1111111111111111111111111",
    "Ed25519SigVerify111111111111111111111111111",
    "KeccakSecp256k11111111111111111111111111111",
    # Ubiquitous public program IDs
    "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr",
    "Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo",
    "metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s",
    "namesLPneVptA9Z5rqUDD9tMTWEJwofgaYwp8cawRkX",
    "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
    # Common oracle / infra
    "HEvSKofvBgfaexv23kMabbYqxasxU3mQ4ibBMEmJWHny",
})


# --- Context-based hash-not-secret suppression ----------------------------
# If the 64-hex match sits inside code that names it as a hash / signature /
# proof / integrity digest, skip it. These are the tokens that appear near
# non-secret 64-hex in real production bundles.
_HASH_CONTEXT_MARKERS = re.compile(
    r"(?i)"
    r"\b(?:"
    r"sha1|sha256|sha384|sha512|sha3|keccak|blake2|"
    r"integrity|subresource|"
    r"hash|hashed|hashes|contenthash|content_hash|chunkhash|filehash|"
    r"chunk|bundle|module|"
    r"txhash|tx_hash|txid|blockhash|block_hash|parenthash|statehash|"
    r"merkle|proof|leaf|commitment|"
    r"digest|checksum|"
    r"signature|sig|signed|hex_signature|"
    r"selector|methodid|method_id|funcsig|func_sig|"
    r"topic|topics|logindex|"
    r"cid|ipfs|arweave|"
    r"nonce|salt|"
    r"bytecode|deployedbytecode|creationcode|"
    # Oracle price feed IDs (Pyth, Chainlink, Chronicle, RedStone)
    r"pythid|pyth_id|feedid|feed_id|pricefeed|price_feed|priceid|price_id|"
    r"oracleid|oracle_id|chainlink|"
    # EIP magic values / discriminators
    r"eip6492|eip_6492|magicbytes|magic_bytes|magicvalue|magic_value|"
    r"discriminator|typehash|type_hash|domainseparator|domain_separator|"
    # BIP-39 wordlist checksums (one per supported language)
    r"bip39|bip_39|wordlist|wordlists|dictionary|"
    r"english|french|spanish|italian|japanese|korean|czech|portuguese|"
    r"chinese_simplified|chinese_traditional|"
    # BIP-340 Schnorr signature tag hashes + related cryptographic constants
    r"bip0340|bip_0340|tagged_hash|taggedhash|schnorr|challenge|"
    # OpenSea Seaport / marketplace conduit keys (padded addresses)
    r"conduit|conduitkey|conduit_key|zone|zonekey"
    r")\b"
)

# Ethereum test / burn / vanity addresses that show up as literals.
_KNOWN_ETH_LITERALS = frozenset(x.lower() for x in {
    "0x" + "0" * 64,   # all-zero
    "0x" + "f" * 64,   # all-f
    # secp256k1 curve order n and half-n
    "0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
    "0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0",
    # Ethereum-specific well-known: keccak256("") and keccak256("Transfer(...)")
    "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
    "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
})


# --- BIP-39 exclusion tokens ---------------------------------------------
# Common English words that never appear in the BIP-39 wordlist. If any
# show up inside a candidate "mnemonic" run, it's not a mnemonic.
_BIP39_EXCLUSION_WORDS = frozenset({
    "the", "and", "with", "this", "that", "from", "have", "will", "your",
    "you", "they", "them", "was", "were", "for", "not", "but", "our", "his",
    "her", "she", "him", "who", "what", "when", "where", "why", "how",
    "which", "than", "then", "very", "just", "also", "some", "any", "all",
    "one", "two", "three", "four", "five", "six", "seven", "eight", "nine",
    "ten", "css", "html", "app", "api", "url", "http", "https", "get",
    "put", "post", "delete", "user", "auth", "login", "logout", "wallet",
    "connect", "click", "submit", "email", "password", "input", "button",
})


def _plausible_bip39_run(value: str) -> bool:
    words = [w.strip(".,;:").lower() for w in value.split()]
    if not (12 <= len(words) <= 24) or len(words) not in (12, 15, 18, 21, 24):
        return False
    # BIP-39 words are 3-8 chars, all lowercase letters, no digits.
    for w in words:
        if not w.isalpha():
            return False
        if not (3 <= len(w) <= 8):
            return False
        if w in _BIP39_EXCLUSION_WORDS:
            return False
    # Real mnemonics have high word diversity — bail on repeats > 25%.
    if len(set(words)) < int(len(words) * 0.75):
        return False
    return True


def _is_hash_context(surrounding: str) -> bool:
    """True if the code near the match names it as a hash/proof/digest."""
    return bool(_HASH_CONTEXT_MARKERS.search(surrounding))


def _is_url_path_hex(content: str, start: int, end: int) -> bool:
    """True if the 64-hex is embedded in what looks like a URL path
    (e.g., ``/static/abc…def.js``)."""
    before = content[max(0, start - 12): start]
    after = content[end: end + 12]
    # File-name-shaped context
    if any(x in after for x in (".js", ".mjs", ".css", ".map",
                                 ".woff", ".woff2", ".png", ".svg",
                                 ".jpg", ".webp", ".json")):
        return True
    if before.endswith("/") or "/" in before[-4:]:
        return True
    return False


def _is_part_of_longer_hex(content: str, start: int, end: int) -> bool:
    """True if this 64-hex is actually the middle of a longer hex string
    (signatures, ABI-encoded calldata, bytecode)."""
    # Look outward up to 512 chars for continuation of [0-9a-f]
    ext_before = 0
    i = start - 1
    while i >= 0 and i > start - 512 and content[i] in "0123456789abcdefABCDEF":
        ext_before += 1
        i -= 1
    ext_after = 0
    j = end
    while j < len(content) and j < end + 512 and content[j] in "0123456789abcdefABCDEF":
        ext_after += 1
        j += 1
    # If the surrounding hex extends by more than 8 chars, it's not a 32-byte value.
    return (ext_before + ext_after) > 8


# --- Bundler dependency array false-positive suppression ------------------
# Vite (__vite__mapDeps), webpack (webpackChunkId), Rollup, Parcel, and
# other bundlers emit arrays of integer module/chunk indices inside JS
# bundles. These arrays can be exactly 64 elements with values in [0, 255]
# when the app has ~64-250 chunks — colliding perfectly with the
# solana_keypair_array regex.
#
# Real ed25519 private keys have specific statistical properties:
#   - Byte values are uniformly distributed across 0-255
#   - Sequential pair direction is ~50% increasing (coin-flip)
#   - No structural bias toward low or high values
#
# Bundler arrays are structurally different:
#   - max(values) is typically < 200 (bounded by total chunk count)
#   - Often mostly-increasing (sorted dependency order)
#   - Surrounded by bundler-specific syntax (mapDeps, import(), etc.)

_BUNDLER_CONTEXT_MARKERS = re.compile(
    r"(?i)"
    r"(?:"
    r"__vite__mapDeps|vite_mapDeps|mapDeps|"
    r"__webpack_require__|webpackChunk|webpackModule|"
    r"__rollup_|rollupChunk|"
    r"__parcel_|parcelRequire|"
    r"import\s*\(\s*[`'\"]\.\/|"
    r"lazy\s*\(\s*\(\s*\)\s*=>|"
    r"React\.lazy|useCallback|createContext|"
    r"__vite__mapDeps\.viteFileDeps|"
    r"chunk|module|deps|dependencies"
    r")"
)


def _is_bundler_dep_array(
    nums: list[int],
    content: str,
    start: int,
    end: int,
    surrounding: str,
) -> bool:
    """Return True if the 64-int array is a bundler dependency map, not a key.

    Uses three independent signals — any TWO passing = suppress:
      1. Context: bundler syntax nearby (strongest signal)
      2. Distribution: max value < 200 (keys use full 0-255 range)
      3. Monotonicity: >65% increasing pairs (random = ~50%)
    """
    signals = 0

    # Signal 1: Bundler context in surrounding code
    # Expand the window beyond the default ±80 chars for more context
    ctx_start = max(0, start - 200)
    ctx_end = min(len(content), end + 200)
    wide_context = content[ctx_start:ctx_end]
    if _BUNDLER_CONTEXT_MARKERS.search(wide_context):
        signals += 2  # Strong signal — auto-suppress on its own

    # Signal 2: Value distribution — real keys spread across full byte range.
    # Bundler indices are bounded by total chunk count (rarely > 200).
    max_val = max(nums)
    min_val = min(nums)
    if max_val < 200:
        signals += 1
    # Even stricter: if all 64 values are unique AND max < 150,
    # it's almost certainly sequential indices, not random bytes.
    if len(set(nums)) == len(nums) and max_val < 150:
        signals += 1

    # Signal 3: Monotonicity — count increasing adjacent pairs.
    # Random bytes: ~50% increasing. Bundler dep arrays: 65-80%+
    # because dependencies are often listed in roughly sorted order.
    increasing = sum(1 for i in range(len(nums) - 1) if nums[i] < nums[i + 1])
    monotonicity = increasing / (len(nums) - 1)
    if monotonicity > 0.65:
        signals += 1

    # Signal 4: Gap analysis — real random bytes rarely have the specific
    # "small integers counting up" pattern. If the median is < 80 and the
    # standard deviation is < 40, it's index-shaped, not key-shaped.
    sorted_nums = sorted(nums)
    median = sorted_nums[len(sorted_nums) // 2]
    mean = sum(nums) / len(nums)
    variance = sum((x - mean) ** 2 for x in nums) / len(nums)
    stddev = variance ** 0.5
    if median < 80 and stddev < 40:
        signals += 1

    # Two or more signals = suppress. Context alone (score=2) is enough.
    return signals >= 2


def _is_probably_secret(
    kind: str,
    value: str,
    content: str,
    start: int,
    end: int,
    surrounding: str,
) -> bool:
    # ------------ JWT: handled by jwt_module now ---------------------------
    if kind == "jwt_token":
        return False

    # ------------ Solana pubkeys -----------------------------------------
    if kind == "solana_private_key_base58":
        if value in _KNOWN_SOLANA_PUBKEYS:
            return False
        # Solana keypair secret keys base58-encode to 87-88 chars; anything
        # else is either a pubkey (43-44) or a signature (86-88 but different
        # entropy profile). We keep 87-88 as the target band; the pubkey
        # allowlist filters the common noise.
        if not (86 <= len(value) <= 89):
            return False
        # Signatures show up inline as base58 of exactly 88 chars right
        # after signature-adjacent markers. Bail on obvious signature context.
        if _is_hash_context(surrounding):
            return False

        # Token/contract address context — if the hex is surrounded by
        # name, symbol, decimals, address fields, it's a contract address not a key
        token_context_markers = re.compile(
            r"(?i)(?:name|symbol|decimals|address|token|coin|currency|"
            r"mint|contract|chainId|chain_id|logoURI|logo_uri|"
            r"coingecko|coinmarketcap|native)"
        )
        ctx_start = max(0, start - 150)
        ctx_end = min(len(content), end + 150)
        token_window = content[ctx_start:ctx_end]
        # If 3+ token-context markers appear near the hex, it's a contract address
        token_hits = len(token_context_markers.findall(token_window))
        if token_hits >= 2:
            return False
        return True

    # ------------ Ethereum private keys ----------------------------------
    if kind == "ethereum_private_key":
        low = value.lower()
        if low in _KNOWN_ETH_LITERALS:
            return False
        # EC curve constants — secp256k1 / Ed25519 / P-256 / P-384 field
        # primes, generator coordinates, endomorphism scalars, etc. These
        # are embedded verbatim in every crypto library and are never keys.
        if _kh_is_curve(low):
            return False
        stripped = value[2:].lower()
        if stripped == "0" * 64 or len(set(stripped)) < 4:
            return False
        # Right-padded 20-byte address (e.g. Seaport / OpenSea conduit keys):
        # 40 significant hex chars followed by 24+ zeros. Real private keys
        # do not have that structure.
        if stripped[40:].count("0") >= 20 and stripped[40:] != stripped[40:60] + stripped[60:]:
            pass  # keep dead branch simple
        if stripped.endswith("0" * 20):
            return False
        if _is_part_of_longer_hex(content, start, end):
            return False
        if _is_url_path_hex(content, start, end):
            return False
        if _is_hash_context(surrounding):
            return False

        # Token/contract address context — if the hex is surrounded by
        # name, symbol, decimals, address fields, it's a contract address not a key
        token_context_markers = re.compile(
            r"(?i)(?:name|symbol|decimals|address|token|coin|currency|"
            r"mint|contract|chainId|chain_id|logoURI|logo_uri|"
            r"coingecko|coinmarketcap|native)"
        )
        ctx_start = max(0, start - 150)
        ctx_end = min(len(content), end + 150)
        token_window = content[ctx_start:ctx_end]
        # If 3+ token-context markers appear near the hex, it's a contract address
        token_hits = len(token_context_markers.findall(token_window))
        if token_hits >= 2:
            return False
        return True

    # ------------ BIP-39 mnemonic phrases --------------------------------
    if kind == "bip39_mnemonic_hint":
        return _plausible_bip39_run(value)

    # ------------ Solana keypair byte array -------------------------------
    if kind == "solana_keypair_array":
        try:
            nums = [int(x.strip()) for x in value.strip("[]").split(",")]
        except ValueError:
            return False
        if not (all(0 <= n <= 255 for n in nums) and len(nums) == 64):
            return False
        # Reject arrays that are obviously not random — <20 unique bytes
        # is almost certainly a lookup table, not a key.
        if len(set(nums)) < 20:
            return False
        # BIP-340 tag hashes and other cryptographic constants come as
        # concatenated 32-byte hashes (64 bytes total, high entropy). Any
        # hash-context marker nearby (BIP0340, TAGGED_HASH, Schnorr, etc.)
        # means this is a library constant, not a key.
        if _is_hash_context(surrounding):
            return False
        # Also: the first half equals the second half is a strong tag-hash
        # signature (BIP-340 concatenates the same hash twice).
        if nums[:32] == nums[32:]:
            return False
        # --- v2.1.1: Bundler/framework FP suppression ---------------------
        # Vite __vite__mapDeps, webpack chunk maps, and other bundler
        # dependency arrays are 64-int arrays of module indices that happen
        # to fall in [0, 255]. They are NOT keys.
        if _is_bundler_dep_array(nums, content, start, end, surrounding):
            return False
        return True

    # ------------ Generic bearer / API keys ------------------------------
    if kind == "generic_bearer_token":
        # Skip if the "token" is a common placeholder / documentation value
        low = value.lower()
        if any(marker in low for marker in (
            "your_token", "your-token", "example", "xxxxx", "placeholder",
            "<token>", "insert_token", "token_here",
        )):
            return False
        return True

    # ------------ WalletConnect project IDs are public --------------------
    # WC project IDs are meant to be shipped to the client. Downgrade elsewhere
    # via _severity_for but do not suppress.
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
    low = {
        # WalletConnect project IDs are designed to be client-visible.
        "walletconnect_project_id",
    }
    if kind in critical:
        return Severity.CRITICAL
    if kind in high:
        return Severity.HIGH
    if kind in low:
        return Severity.LOW
    return Severity.MEDIUM


async def run(target: str, bucket: FindingBucket, assets: dict[str, Any]) -> None:
    seen: set[tuple[str, str]] = set()
    for asset_url, content in assets.get("text", {}).items():
        if not isinstance(content, str):
            continue
        for kind, pattern in SECRET_PATTERNS.items():
            for match in pattern.finditer(content):
                value = match.group(0)
                start = max(0, match.start() - 80)
                end = min(len(content), match.end() + 80)
                surrounding = content[start:end]
                if not _is_probably_secret(
                    kind, value, content, match.start(), match.end(), surrounding
                ):
                    continue
                key = (kind, value[:24])
                if key in seen:
                    continue
                seen.add(key)
                context = surrounding.replace("\n", " ").replace("\r", " ")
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
