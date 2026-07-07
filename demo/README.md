# KeyHunter demo

A self-contained end-to-end smoke test. Generates a fresh Solana keypair, seeds a mock wallet-app bundle, serves it over HTTP, points KeyHunter at it, and shows the tiered output.

## Run it

```bash
pip install -r requirements.txt
python demo/run_demo.py
```

The runner is fully hermetic:

- Fresh keypair generated in memory on every invocation.
- `bundle.js` (with the real keypair filled in) is written to `demo/bundle.js` and deleted on exit.
- Ephemeral HTTP server on a random free port.
- Report written to `demo/report.json` and deleted on exit (`--keep` to preserve).

Nothing here touches `git`. `demo/bundle.js` and `demo/report.json` are `.gitignore`d.

## What the demo proves

- **`crypto_valid` × 2** — a fresh Solana keypair, once in base58 form and once as a 64-int JSON array. Both extraction paths produce the same derived pubkey.
- **`test_vector` × 3** — Anvil #0 EVM hex key and the canonical `abandon × 11 about` BIP39 mnemonic (matched twice: in the JS bundle and in an inline `<script>`).
- **`pattern` × 3** — Helius / Alchemy / Infura URL keys held at `pattern` tier. Rerun with `--probe-apikeys` on real keys to promote them to `api_confirmed`.

## What the demo proves is *not* flagged

Three plants seeded specifically to exercise the false-positive filters:

| Plant | Regex would match? | KeyHunter verdict | Why |
|---|---|---|---|
| `"the fast easy way to trade coins on the new best hot chain"` | Yes (12 short words) | Rejected | BIP39 checksum invalid |
| `"cache-8f7d...9e8f-extra"` (contains 64 hex chars) | Yes | Rejected | Embedded in longer hex context |
| 88-char base58 alphabet string | Yes | Rejected | ed25519 pubkey derivation mismatch |
