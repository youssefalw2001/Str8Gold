"""Signatures, patterns, and constants for the SentinelScan engine."""
from __future__ import annotations

import re
from typing import Final

USER_AGENT: Final[str] = (
    "SentinelScan/1.0 (+audit; contact=security@example.com)"
)

DEFAULT_TIMEOUT: Final[float] = 15.0
DEFAULT_CONCURRENCY: Final[int] = 20
MAX_ASSET_BYTES: Final[int] = 20 * 1024 * 1024  # 20 MB per asset ceiling

# --- Sensitive path enumeration -------------------------------------------
SENSITIVE_PATHS: Final[tuple[str, ...]] = (
    ".env", ".env.local", ".env.production", ".env.development", ".env.staging",
    ".env.backup", ".env.example", ".env.old",
    ".git/config", ".git/HEAD", ".git/index", ".git/logs/HEAD",
    ".gitignore", ".gitconfig",
    ".svn/entries", ".svn/wc.db",
    ".hg/store", ".hg/hgrc",
    ".DS_Store", "Thumbs.db",
    ".aws/credentials", ".aws/config",
    ".npmrc", ".yarnrc", ".pypirc",
    "config.json", "config.js", "config.yml", "config.yaml", "config.php",
    "settings.json", "credentials.json", "secrets.json", "auth.json",
    "database.yml", "database.json", "db.json",
    "docker-compose.yml", "docker-compose.yaml", "Dockerfile",
    "backup.zip", "backup.tar.gz", "backup.sql", "dump.sql", "db.sql",
    "site.zip", "www.zip", "backup.tar", "site.tar.gz",
    "phpinfo.php", "info.php", "test.php",
    "wp-config.php", "wp-config.bak", "wp-config.php.bak",
    "server-status", "server-info", "status", "metrics",
    "debug", "console", "actuator", "actuator/env", "actuator/heapdump",
    "admin", "admin/", "admin.php", "administrator/",
    "phpmyadmin/", "adminer.php",
    "robots.txt", "sitemap.xml", "sitemap_index.xml",
    "package.json", "package-lock.json", "yarn.lock", "composer.json",
    "composer.lock", "Gemfile", "Gemfile.lock", "requirements.txt",
    ".well-known/security.txt", ".well-known/openid-configuration",
    "swagger.json", "swagger-ui.html", "api-docs", "openapi.json",
    "graphql", "graphiql", "playground",
    ".vscode/settings.json", ".idea/workspace.xml",
    "id_rsa", "id_rsa.pub", "id_ed25519",
    ".htpasswd", ".htaccess",
    "web.config", "elmah.axd", "trace.axd",
    ".buildpath", ".project",
    "app.log", "error.log", "access.log", "debug.log",
    # --- Web3 / Solana specific ---
    "keypair.json", "wallet.json", "id.json",
    "solana-keypair.json", "phantom-wallet.json",
    ".anchor/", "target/deploy/",
    "hardhat.config.js", "truffle-config.js", "foundry.toml",
    ".mnemonic", "mnemonic.txt", "seed.txt", "wallet.txt",
    "private.key", "priv.key",
)

# --- Security headers with expected values --------------------------------
REQUIRED_SECURITY_HEADERS: Final[dict[str, str]] = {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "restrictive policy required",
    "x-frame-options": "DENY or SAMEORIGIN",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin or stricter",
    "permissions-policy": "restrictive feature policy",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-embedder-policy": "require-corp",
    "cross-origin-resource-policy": "same-origin",
}

# --- Secret detection patterns --------------------------------------------
# Ordered from highest specificity to lowest to reduce false positives.
SECRET_PATTERNS: Final[dict[str, re.Pattern[str]]] = {
    "solana_private_key_base58": re.compile(
        r"\b[1-9A-HJ-NP-Za-km-z]{87,88}\b"
    ),
    "solana_keypair_array": re.compile(
        r"\[\s*(?:\d{1,3}\s*,\s*){63}\d{1,3}\s*\]"
    ),
    "ethereum_private_key": re.compile(
        r"(?<![a-fA-F0-9])0x[a-fA-F0-9]{64}(?![a-fA-F0-9])"
    ),
    "bip39_mnemonic_hint": re.compile(
        r"\b(?:[a-z]{3,8}\s+){11,23}[a-z]{3,8}\b"
    ),
    "aws_access_key": re.compile(
        r"\b(?:AKIA|ASIA|AIDA|AGPA|AROA|ANPA|ANVA)[A-Z0-9]{16}\b"
    ),
    "aws_secret_key": re.compile(
        r"(?i)aws.{0,20}?(?:secret|private).{0,20}?['\"][a-zA-Z0-9/+=]{40}['\"]"
    ),
    "google_api_key": re.compile(
        r"\bAIza[0-9A-Za-z_\-]{35}\b"
    ),
    "stripe_secret_key": re.compile(
        r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{24,99}\b"
    ),
    "github_token": re.compile(
        r"\bghp_[0-9a-zA-Z]{36}\b|\bgho_[0-9a-zA-Z]{36}\b|"
        r"\bghs_[0-9a-zA-Z]{36}\b|\bghu_[0-9a-zA-Z]{36}\b"
    ),
    "slack_token": re.compile(
        r"\bxox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24,34}\b"
    ),
    "jwt_token": re.compile(
        r"\beyJ[a-zA-Z0-9_\-]{10,}\.eyJ[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}\b"
    ),
    "openai_api_key": re.compile(
        r"\bsk-[a-zA-Z0-9]{20,}T3BlbkFJ[a-zA-Z0-9]{20,}\b"
    ),
    "helius_api_key_url": re.compile(
        r"helius-rpc\.com/\?api-key=([a-f0-9\-]{16,})"
    ),
    "alchemy_api_key": re.compile(
        r"(?i)alchemy(?:api)?\.com/v2/([a-zA-Z0-9_\-]{20,})"
    ),
    "infura_project_id": re.compile(
        r"(?i)infura\.io/(?:v3|ws/v3)/([a-f0-9]{32})"
    ),
    "quicknode_endpoint": re.compile(
        r"(?i)https?://[\w\-]+\.(?:quiknode|quicknode)\.pro/([a-f0-9]{40,})"
    ),
    "moralis_api_key": re.compile(
        r"(?i)moralis.{0,30}?['\"]([a-zA-Z0-9]{60,})['\"]"
    ),
    "walletconnect_project_id": re.compile(
        r"(?i)projectId\s*[:=]\s*['\"]([a-f0-9]{32})['\"]"
    ),
    "etherscan_api_key": re.compile(
        r"(?i)etherscan.{0,30}?(?:apikey|api_key)\s*[:=]\s*['\"]([A-Z0-9]{34})['\"]"
    ),
    "solscan_api_key": re.compile(
        r"(?i)solscan.{0,30}?(?:apikey|api_key|token)\s*[:=]\s*['\"]([a-zA-Z0-9\-_]{20,})['\"]"
    ),
    "generic_bearer_token": re.compile(
        r"(?i)authorization:\s*bearer\s+([a-zA-Z0-9\-_.=]{20,})"
    ),
    "private_key_pem": re.compile(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
    ),
    "connection_string_postgres": re.compile(
        r"postgres(?:ql)?://[^:\s'\"]+:[^@\s'\"]+@[^\s/'\"]+/\w+"
    ),
    "connection_string_mongo": re.compile(
        r"mongodb(?:\+srv)?://[^:\s'\"]+:[^@\s'\"]+@[^\s/'\"]+"
    ),
    "connection_string_mysql": re.compile(
        r"mysql://[^:\s'\"]+:[^@\s'\"]+@[^\s/'\"]+/\w+"
    ),
    "connection_string_redis": re.compile(
        r"redis://(?:[^:\s'\"]+:[^@\s'\"]+@)?[^\s/'\"]+:\d+"
    ),
    "sendgrid_api_key": re.compile(
        r"\bSG\.[a-zA-Z0-9_\-]{22}\.[a-zA-Z0-9_\-]{43}\b"
    ),
    "twilio_sid_key": re.compile(
        r"\bAC[a-z0-9]{32}\b|\bSK[a-z0-9]{32}\b"
    ),
    "mapbox_token": re.compile(
        r"\bpk\.[a-zA-Z0-9_\-]{20,}\.[a-zA-Z0-9_\-]{20,}\b"
    ),
    "discord_webhook": re.compile(
        r"https?://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w\-]+"
    ),
    "telegram_bot_token": re.compile(
        r"\b\d{9,10}:[a-zA-Z0-9_\-]{35}\b"
    ),
}

# --- Known drainer / phishing JS signatures -------------------------------
# (regex, description) — patterns to surface for manual audit, not per se
# indicators of malice on their own. Context is everything.
DRAINER_JS_SIGNATURES: Final[tuple[tuple[str, str], ...]] = (
    (r"eth_sign(?:TypedData(?:_v[34])?)?\s*[('\"]",
     "eth_sign / signTypedData usage — audit for blind-signing"),
    (r"setApprovalForAll\s*\(",
     "setApprovalForAll — mass NFT approval, prime drainer vector"),
    (r"\bpermit\s*\(\s*(?:owner|address|_?owner)",
     "ERC-2612 permit — offline signature approval"),
    (r"signAllTransactions\s*\(",
     "Solana signAllTransactions — mass transaction signing"),
    (r"VersionedTransaction\s*(?:\.deserialize|\.from)",
     "VersionedTransaction constructed from remote payload"),
    (r"SystemProgram\.transfer\s*\(",
     "SOL transfer instruction — verify recipient origin"),
    (r"createTransferInstruction\s*\(",
     "SPL token transfer instruction"),
    (r"createTransferCheckedInstruction\s*\(",
     "Checked SPL transfer instruction"),
    (r"getParsedTokenAccountsByOwner",
     "Wallet token enumeration — drainer reconnaissance pattern"),
    (r"getTokenAccountsByOwner",
     "Wallet token enumeration — drainer reconnaissance pattern"),
    (r"window\.solana\.connect\s*\(",
     "Direct Phantom connect — audit for auto-approve / silent connect"),
    (r"window\.ethereum\.request\s*\(\s*\{\s*method:\s*['\"]eth_requestAccounts",
     "MetaMask eth_requestAccounts — verify origin gating"),
    (r"atob\s*\(\s*['\"][A-Za-z0-9+/=]{200,}['\"]",
     "Large base64 blob decoded at runtime — obfuscation indicator"),
    (r"eval\s*\(\s*atob\s*\(",
     "eval(atob(...)) — active runtime obfuscation, high suspicion"),
    (r"\bnew\s+Function\s*\(\s*atob\s*\(",
     "new Function(atob(...)) — dynamic code assembly from base64"),
    (r"(?:_0x[a-f0-9]{4,6}\[){10,}",
     "Obfuscator.io array pattern — high-confidence obfuscation"),
    (r"String\.fromCharCode\s*\(\s*(?:\d+\s*,\s*){50,}",
     "Long fromCharCode chain — obfuscation payload assembly"),
)

# Public wallets flagged by community trackers as drainer receivers.
# In production wire these to live feeds (ScamSniffer, Chainabuse, Blowfish).
KNOWN_DRAINER_ADDRESSES: Final[frozenset[str]] = frozenset({
    # Ethereum drainer sinks (sample — replace with live feed)
    "0x0000db5c8b030ae20308ac975898e09741e70000",
    "0x000000fee13a103a10d593b9ae06b3e05f2e7e1c",
    # Solana drainer sinks (sample — replace with live feed)
    "DrainerAddressPlaceholder0000000000000000000",
})

# Hosts commonly associated with drainer kits and phishing infrastructure.
SUSPICIOUS_HOSTS: Final[frozenset[str]] = frozenset({
    "drainer.sh", "drainerkit.io",
    "walletdrain.xyz", "seedreveal.io",
    "pinksale-drain.com", "phantomwallet-connect.com",
    "solflare-connect.com", "metamask-verify.com",
})

# --- CSP directives to require and dangerous tokens -----------------------
CSP_REQUIRED_DIRECTIVES: Final[tuple[str, ...]] = (
    "default-src", "script-src", "object-src", "base-uri", "frame-ancestors",
)

CSP_DANGEROUS_TOKENS: Final[tuple[str, ...]] = (
    "'unsafe-inline'", "'unsafe-eval'", "data:", "http:",
)

# Subdomain-takeover fingerprints: CNAME target substring -> service name.
TAKEOVER_FINGERPRINTS: Final[dict[str, str]] = {
    "github.io": "GitHub Pages",
    "herokuapp.com": "Heroku",
    "cloudfront.net": "CloudFront",
    "wordpress.com": "WordPress",
    "s3.amazonaws.com": "AWS S3",
    "azurewebsites.net": "Azure App Service",
    "netlify.app": "Netlify",
    "vercel.app": "Vercel",
    "surge.sh": "Surge",
    "readthedocs.io": "Read the Docs",
    "ghost.io": "Ghost",
    "shopify.com": "Shopify",
    "tumblr.com": "Tumblr",
    "unbouncepages.com": "Unbounce",
    "pantheonsite.io": "Pantheon",
    "helpjuice.com": "Helpjuice",
    "helpscoutdocs.com": "HelpScout",
    "zendesk.com": "Zendesk",
    "statuspage.io": "Statuspage",
    "webflow.io": "Webflow",
    "bitbucket.io": "Bitbucket",
    "fastly.net": "Fastly",
    "storage.googleapis.com": "Google Cloud Storage",
}
