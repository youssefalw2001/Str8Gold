# Meridian

Multi-surface threat attribution engine. Give it one indicator, get back a full campaign graph.

## What it does

Given **any** IoC — a URL, domain, IP, EVM/Solana address, or JS bundle fingerprint — Meridian reconstructs the full campaign graph by expanding across every reachable surface in parallel:

- **DNS** — A/AAAA/NS/MX/TXT resolution + reverse-DNS
- **Certificate Transparency** — every SAN on every cert ever issued for the target (crt.sh)
- **WHOIS** — registrant identity as a pivot node so sibling domains cluster
- **HTTP** — the live site, all `<script src>` assets, all inline scripts
- **JS bundle fingerprinting** — normalized structural hash that catches obfuscated variants of the same drainer bundle
- **EVM (10 chains)** — deployer, funding source, transaction counterparties via Etherscan v2 unified API
- **Solana** — program owner, funding signer, signature history
- **Post-expansion clustering** — similarity edges linking domains that share a registrant, contracts that share a deployer, wallets that share a funder, bundles that share a normalized fingerprint

Output: an interactive force-directed graph (HTML), a full JSON dump, a Neo4j Cypher import, and a Mermaid diagram. Every component in the graph is scored and labeled as a candidate campaign.

## Why it's different

- **Cross-surface identity merging.** A domain reached via DNS resolution + a domain found as a crt.sh SAN + a domain seen in an HTTP redirect = one node, not three.
- **Normalized JS fingerprinting.** Strips whitespace + string literals + numeric literals, then SHAs the structural skeleton. Two obfuscated drainer variants land on the same fingerprint. Existing tools hash raw bytes and miss variants.
- **Multi-chain unified EVM.** One code path, 10 chains (ETH, BSC, Polygon, Arbitrum, Optimism, Base, Avalanche, Fantom, Linea, Scroll) via the Etherscan v2 `chainid` parameter.
- **Budgeted expansion.** Depth cap + node cap + wall-clock cap. Adversarial wildcard-cert operators don't blow up the graph.
- **7-day SQLite cache.** Rerun the same seed → ~100× faster.

## Install

```bash
pip install -r requirements.txt
```

Optional API keys via environment:

- `METEA_ETHERSCAN_KEY` — Etherscan v2 unified key (works without one at 5 rps)
- `METEA_SOLANA_RPC` — override the default Solana public RPC (mainnet-beta by default)

## Usage

```bash
# Expand from a suspect front-end URL
python -m meridian expand https://suspect-site.example \
    --html report.html --json report.json

# From a wallet or contract address (multi-chain sweep)
python -m meridian expand 0xdeadbeef... --chains eth,bsc,polygon,arbitrum \
    --depth 3 --html wallet.html

# From a domain — DNS + WHOIS + CT + HTTP + all discovered wallets
python -m meridian expand suspect.example --depth 4 --max-nodes 800

# From a JS bundle fingerprint (structural hash)
python -m meridian expand js:8f7d9c6b5a4d3e2f1a0b9c8d7e6f5a4b

# Passive-only (no live HTTP fetch)
python -m meridian expand suspect.example --no-http --no-onchain

# Cache management
python -m meridian cache-stats
python -m meridian cache-purge
```

## IoC types accepted

| Input | Detected as |
|---|---|
| `https://foo.com/bar` | URL |
| `foo.com` / `sub.foo.com` | DOMAIN |
| `1.2.3.4` | IP |
| `0xabc...` (40 hex) | WALLET_EVM (or CONTRACT_EVM with `--chain contract:eth`) |
| Base58 32-44 chars | WALLET_SOL |
| `js:<64-hex>` | JS_BUNDLE (normalized fingerprint) |
| 40 or 64 hex chars | FILE_HASH |

## Output artifacts

- **JSON** (`--json`) — full graph dump with campaigns, scores, stats
- **HTML** (`--html`) — self-contained interactive graph (vis-network, no build)
- **Cypher** (`--cypher`) — `cat report.cypher | cypher-shell -u neo4j -p ...` and it's in your local Neo4j
- **Mermaid** (`--mermaid`) — markdown-embeddable graph for reports

## Architecture

```
meridian/
    node.py          # Node/Edge model + IoC parsing
    graph.py         # CampaignGraph with identity-merged upsert
    cache.py         # SQLite 7-day TTL cache
    orchestrator.py  # BFS expansion, depth+budget+concurrency
    similarity.py    # Post-pass clustering edges
    scoring.py       # Component partition + campaign labeling
    report.py        # JSON / HTML / Cypher / Mermaid emitters
    cli.py           # argparse entry
    collectors/
        base.py      # Collector protocol
        pki.py       # DNS + crt.sh
        whois_.py    # WHOIS
        http_.py     # Fetch + JS normalize + IoC extract
        evm.py       # Etherscan v2 across 10 chains
        solana.py    # Solana RPC
```

## Performance notes

- **Concurrency:** every collector has a per-instance `Semaphore`; the orchestrator processes BFS layers of up to 24 nodes in parallel. On a 1 Gbps link with a warm cache, a full 3-depth expansion of a domain seed returns in **5–15 seconds** for typical drainer campaigns and **60–120 seconds** cold.
- **Caching:** every external call goes through SQLite (WAL mode). Reruns against the same seed take ~1 second.
- **Node budget:** default 500. Wildcard-cert operators (issued 10K+ SANs for one org) get truncated at the 200-SAN mark per node.
- **Rate limits:** Etherscan free tier = 5 rps → EVM collector concurrency capped at 5. crt.sh gets 6, Solana RPC gets 4, WHOIS gets 4.

## Authorization

Run this only against systems you own or have written authorization to investigate. Meridian is an attribution engine for defensive research and incident reconstruction — not a scraping tool.
