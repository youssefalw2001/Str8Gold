"""Exposure enumeration — sensitive files, backup artifacts, debug endpoints."""
from __future__ import annotations

import asyncio
from urllib.parse import urljoin

from ..config import SENSITIVE_PATHS
from ..findings import Finding, FindingBucket, Severity
from ..http_client import fetch


# Filename -> tuple of byte markers indicating a real hit.
_INDICATIVE_MARKERS: dict[str, tuple[bytes, ...]] = {
    ".env": (b"=", b"_KEY=", b"SECRET"),
    "HEAD": (b"ref: refs/", b"refs/heads/"),
    "config": (b"[core]", b"[remote"),
    "wp-config.php": (b"DB_PASSWORD", b"AUTH_KEY"),
    ".htpasswd": (b":",),
    "keypair.json": (b"[",),
    "id.json": (b"[",),
    "solana-keypair.json": (b"[",),
    "phantom-wallet.json": (b"[",),
    ".DS_Store": (b"\x00\x00\x00\x01Bud1",),
    "phpinfo.php": (b"<title>phpinfo()", b"PHP Version"),
    "info.php": (b"<title>phpinfo()", b"PHP Version"),
    "server-status": (b"Apache Server Status",),
    "server-info": (b"Apache Server Information",),
    "swagger.json": (b'"swagger":', b'"openapi":'),
    "openapi.json": (b'"openapi":',),
    "credentials": (b"aws_access_key_id",),
    "sitemap.xml": (b"<urlset", b"<sitemapindex"),
    "robots.txt": (b"User-agent",),
    "package.json": (b'"name":', b'"dependencies":'),
    "id_rsa": (b"-----BEGIN",),
    "id_ed25519": (b"-----BEGIN",),
    "mnemonic.txt": (b"",),
    "seed.txt": (b"",),
    "wallet.txt": (b"",),
    ".mnemonic": (b"",),
}


def _severity_for(path: str) -> Severity:
    critical_keywords = (
        ".env", ".git/", "keypair.json", "id.json", "solana-keypair.json",
        "phantom-wallet.json", "wallet.json", ".mnemonic", "mnemonic.txt",
        "seed.txt", "wallet.txt", "wp-config.php", "id_rsa", "id_ed25519",
        ".htpasswd", ".aws/credentials", "credentials.json", "secrets.json",
        "database.yml", "backup", "dump.sql", "db.sql", "private.key", "priv.key",
        "auth.json",
    )
    medium_keywords = (
        "phpinfo.php", "info.php", "test.php",
        "server-status", "server-info", "actuator", "trace.axd", "elmah.axd",
        "debug", "console", ".DS_Store",
        "swagger", "openapi", "graphiql", "playground", "api-docs",
        "docker-compose", "Dockerfile",
    )
    info_keywords = ("robots.txt", "sitemap.xml", "package.json", "composer.json",
                     "security.txt")

    lp = path.lower()
    if any(k in lp for k in critical_keywords):
        return Severity.CRITICAL
    if any(k in lp for k in medium_keywords):
        return Severity.MEDIUM
    if any(k in lp for k in info_keywords):
        return Severity.INFO
    return Severity.MEDIUM


def _body_indicates_hit(path: str, body: bytes) -> bool:
    filename = path.rstrip("/").split("/")[-1] or path
    markers = _INDICATIVE_MARKERS.get(filename)
    if markers is None:
        # Fallback: does it look like a normal HTML SPA catch-all?
        head = body[:2048].lower()
        if b"<html" in head:
            return False
        return len(body) > 0
    # Empty-marker sentinel means "any 200 with non-empty body is a hit".
    if markers == (b"",):
        return len(body) > 0
    return any(m in body for m in markers)


async def _probe(session, base: str, path: str):
    url = urljoin(base + "/", path)
    result = await fetch(session, url, allow_redirects=False)
    if not result:
        return None
    status, headers, body, final = result
    if status != 200 or not body:
        return None
    ctype = headers.get("content-type", "").lower()
    # SPA guard: if the response is HTML but the requested path is a
    # non-HTML asset (config, secret, keypair, etc.), it is the SPA shell
    # echoing back for an unknown route. Skip regardless of body content.
    non_html_suffixes = (
        ".env", ".json", ".txt", ".sql", ".yml", ".yaml", ".key", ".pem",
        ".DS_Store", "id_rsa", "id_ed25519", ".mnemonic", ".htpasswd",
        "HEAD", "config", ".git", "credentials", "backup", "dump",
    )
    if "text/html" in ctype and any(
        path.lower().endswith(s) or s in path.lower() for s in non_html_suffixes
    ):
        return None
    if "text/html" in ctype and body.lstrip().startswith(b"<"):
        # HTML shell served for what should be a text/binary asset — skip.
        return None
    if not _body_indicates_hit(path, body):
        return None
    return path, (status, headers, body, final)


async def run(target: str, session, bucket: FindingBucket) -> None:
    sem = asyncio.Semaphore(16)

    async def worker(p: str):
        async with sem:
            return await _probe(session, target, p)

    results = await asyncio.gather(*(worker(p) for p in SENSITIVE_PATHS))
    for hit in results:
        if not hit:
            continue
        path, (_status, _headers, body, final) = hit
        preview = body[:400].decode("utf-8", errors="replace")
        bucket.add(Finding(
            module="exposure",
            severity=_severity_for(path),
            title=f"Sensitive path exposed: /{path}",
            target=target,
            detail=f"{final} returned HTTP 200 with indicative content.",
            evidence=preview,
            remediation=(
                "Block this path at the edge (CDN/WAF), remove the file from the "
                "deployment, and rotate any credentials that may have been disclosed."
            ),
        ))
