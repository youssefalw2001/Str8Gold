// Seeded demo bundle TEMPLATE — the runner (`run_demo.py`) fills in the
// __SOL_B58__ and __SOL_ARRAY__ placeholders with a freshly-generated
// keypair on every run, then writes bundle.js (gitignored). Nothing here
// is a real production credential.

// ---- Anvil #0 (public dev key -> test_vector tier) ----------------------
const DEV_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

// ---- Fresh Solana keypair (crypto_valid tier) ---------------------------
const SOL_KEYPAIR_B58 = "__SOL_B58__";

// ---- Same keypair as JSON int array (crypto_valid tier) -----------------
const SOL_KEYPAIR_ARRAY = __SOL_ARRAY__;

// ---- Provider RPC URLs (pattern tier w/o --probe-apikeys) ---------------
const HELIUS_ENDPOINT   = "https://mainnet.helius-rpc.com/?api-key=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
const ALCHEMY_ENDPOINT  = "https://eth-mainnet.alchemyapi.com/v2/synthetic_alchemy_key_placeholder";
const INFURA_ENDPOINT   = "https://mainnet.infura.io/v3/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

// ---- Junk that MUST NOT surface as a leak -------------------------------
// 64-hex embedded in a longer hex context — rejected (not-a-key context)
const CACHE_BUSTER = "cache-8f7d9c6b5a4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f-extra";
// Base58 alphabet chunk — rejected (ed25519 pubkey mismatch)
const NOT_A_KEY = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ123456789abcdefghijklmnopqrstuvwxyz";
// 12 short English words — rejected (BIP39 checksum invalid)
const MARKETING_COPY = "the fast easy way to trade coins on the new best hot chain";

console.log("demo bundle loaded", {
  DEV_KEY, SOL_KEYPAIR_B58, SOL_KEYPAIR_ARRAY,
  HELIUS_ENDPOINT, ALCHEMY_ENDPOINT, INFURA_ENDPOINT,
});
