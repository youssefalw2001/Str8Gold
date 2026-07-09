# omen

Smart-contract rugpull / honeypot / clone detector. Given `(address, chain)`, produces a graded verdict:

- **LIKELY_RUG** — one or more CRITICAL patterns (paused, active mint auth, active freeze auth, or a registry match with CRITICAL severity)
- **SUSPICIOUS** — 2+ HIGH findings
- **REVIEW_REQUIRED** — 1 HIGH finding
- **CAUTION** — 2+ MEDIUM findings
- **CLEAN** — nothing above INFO

## Detection layers

1. **Static bytecode analysis** — EVM opcode disassembly, function-selector extraction, control-flow histogram. Detectors:
   - Hidden mint (`mint()` selector present with the caller-restriction unverified)
   - Transfer blocklist (`blacklist(address)`, `setBlocked` selectors)
   - Pause switch (`pause()` + `paused()`)
   - Selling-disable surface (hardcoded DEX router address + heavy `CALLER` opcode use)
   - Upgradeable proxy (`DELEGATECALL` + EIP-1967 storage slots)
   - Emergency-drain / rescue functions on token contracts
   - `SELFDESTRUCT` opcode presence
   - Fee/tax setters (adjustable buy/sell tax)

2. **Registry match** — SHA-256 of the sorted-joined 4-byte selector list is compared against user-supplied JSON registries of known-bad rug families. Order-independent, so recompiles that keep the same feature set still match. No registry is shipped by default — you build your own.

3. **Live state probes** (via `eth_call`, read-only)
   - `owner()` / `getOwner()` / `admin()` — is ownership renounced?
   - `paused()` — currently paused?
   - `name()` / `symbol()` / `decimals()` / `totalSupply()` — token metadata
   - `transfer(0xdead, 1)` dry-run — does it revert with a suspicious reason (blacklist, paused, "trading disabled")?

4. **Solana track** (`--chain solana`) — reads `getAccountInfo`, extracts SPL mint/freeze authorities and BPF upgrade-authority state. BPF disassembly is deferred to meridian.

## Chains supported (EVM)

```
ethereum bsc polygon arbitrum optimism base
avalanche fantom linea scroll
```

## Usage

```bash
# Basic
omen --address 0x... --chain ethereum

# With user registry of known rug families
omen --address 0x... --chain bsc --registry ~/rugs.json

# Custom RPC (paid provider for reliability)
omen --address 0x... --chain ethereum --rpc-url https://eth-mainnet.g.alchemy.com/v2/YOUR_KEY

# Solana SPL token
omen --address <base58> --chain solana

# JSON + HTML reports
omen --address 0x... --chain ethereum --json out.json --html out.html
```

## Registry file format

```json
{
  "version": 1,
  "families": [
    {
      "family": "ExampleRugTemplate",
      "notes": "Common pattern seen in Q3 2025 sweeps",
      "selector_fingerprint": "abc123...",
      "must_have_selectors": ["40c10f19", "f2fde38b"],
      "must_not_have_selectors": ["715018a6"],
      "min_selectors": 12,
      "severity": "CRITICAL"
    }
  ]
}
```

`selector_fingerprint` matches exactly (fastest path). If absent, the heuristic constraints (`must_have`, `must_not_have`, `min_selectors`) trigger a soft match.

## Non-destructive

Every RPC call is `eth_call` (view-shaped) or `eth_getCode`. No transactions are ever sent. No private keys are needed. Anyone can run omen against any deployed contract.
