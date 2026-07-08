"""Threat intel feed refresher.

Fetches and merges community-maintained scam / drainer / phishing lists
into the local intel database. Sources are pluggable — the defaults point
at public, well-known repositories (Scam Sniffer's GitHub blacklist is
the most reliable community source for phishing domains). Operators can
override the feed URLs via ``--feed-url`` or by wiring their own.

Design:
  * All network calls are async; timeouts are bounded.
  * Refreshed data is written to a JSON cache on disk. The scanner
    opts in via ``load_cached_intel()`` at startup.
  * If the network is unavailable, the scanner still runs — it falls
    back to the static ``intel_data`` frozensets.
  * Every ingested entry is normalized and validated before it lands
    in the cache to prevent a compromised feed from turning the scanner
    into an attack tool.
"""
from __future__ import annotations

import asyncio
import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

import aiohttp


# ---- Default feed sources ------------------------------------------------
# Format: (name, url, parser_key). parser_key selects one of the
# ``_PARSERS`` below.
DEFAULT_FEEDS: tuple[tuple[str, str, str], ...] = (
    ("scam-sniffer-domains",
     "https://raw.githubusercontent.com/scamsniffer/scam-database/main/blacklist/domains.json",
     "json_string_list"),
    ("scam-sniffer-addresses",
     "https://raw.githubusercontent.com/scamsniffer/scam-database/main/blacklist/address.json",
     "json_string_list"),
    ("mew-darklist",
     "https://raw.githubusercontent.com/MyEtherWallet/ethereum-lists/master/src/urls/urls-darklist.json",
     "mew_darklist"),
    ("cryptoscamdb-blacklist",
     "https://raw.githubusercontent.com/CryptoScamDB/blacklist/master/data/urls.yaml",
     "yaml_url_list"),
)

# Where the refreshed cache lives by default.
DEFAULT_CACHE_PATH = Path.home() / ".cache" / "sentinelscan" / "intel_feed.json"

# Per-feed fetch timeout.
FEED_TIMEOUT = 20.0

# Hard ceiling — refuse feeds that try to inject a million entries.
MAX_ENTRIES_PER_FEED = 250_000


# ---- Validation ---------------------------------------------------------
_HOSTNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+$")
_ETH_ADDR_RE = re.compile(r"^0x[a-f0-9]{40}$")
_SOL_ADDR_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")


def _valid_host(value: str) -> str | None:
    v = value.strip().lower().rstrip(".")
    # Strip scheme / path if present
    if "://" in v:
        v = v.split("://", 1)[1]
    v = v.split("/")[0].split("?")[0].split("#")[0]
    if v.startswith("*."):
        v = v[2:]
    if _HOSTNAME_RE.match(v):
        return v
    return None


def _valid_eth(value: str) -> str | None:
    v = value.strip().lower()
    return v if _ETH_ADDR_RE.match(v) else None


def _valid_sol(value: str) -> str | None:
    v = value.strip()
    # Reject values that look like eth addresses (starts with 0x)
    if v.startswith("0x"):
        return None
    return v if _SOL_ADDR_RE.match(v) else None


# ---- Parsers ------------------------------------------------------------
@dataclass(slots=True)
class ParsedFeed:
    hosts: set[str] = field(default_factory=set)
    eth_addresses: set[str] = field(default_factory=set)
    sol_addresses: set[str] = field(default_factory=set)

    def merge(self, other: "ParsedFeed") -> None:
        self.hosts |= other.hosts
        self.eth_addresses |= other.eth_addresses
        self.sol_addresses |= other.sol_addresses

    def to_dict(self) -> dict:
        return {
            "hosts": sorted(self.hosts),
            "eth_addresses": sorted(self.eth_addresses),
            "sol_addresses": sorted(self.sol_addresses),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "ParsedFeed":
        return cls(
            hosts=set(data.get("hosts", [])),
            eth_addresses=set(data.get("eth_addresses", [])),
            sol_addresses=set(data.get("sol_addresses", [])),
        )


def _ingest_strings(values: Iterable, out: ParsedFeed, limit: int) -> None:
    count = 0
    for raw in values:
        if count >= limit:
            break
        if not isinstance(raw, str):
            continue
        # Try each validator; the first match wins.
        h = _valid_host(raw)
        if h:
            out.hosts.add(h)
            count += 1
            continue
        e = _valid_eth(raw)
        if e:
            out.eth_addresses.add(e)
            count += 1
            continue
        s = _valid_sol(raw)
        if s:
            out.sol_addresses.add(s)
            count += 1


def _parse_json_string_list(body: str) -> ParsedFeed:
    out = ParsedFeed()
    try:
        data = json.loads(body)
    except (ValueError, json.JSONDecodeError):
        return out
    if isinstance(data, list):
        _ingest_strings(data, out, MAX_ENTRIES_PER_FEED)
    elif isinstance(data, dict):
        # dict of {value: metadata} — take the keys
        _ingest_strings(data.keys(), out, MAX_ENTRIES_PER_FEED)
    return out


def _parse_mew_darklist(body: str) -> ParsedFeed:
    """MEW darklist: JSON array of {id, url, comment, description}."""
    out = ParsedFeed()
    try:
        data = json.loads(body)
    except (ValueError, json.JSONDecodeError):
        return out
    if not isinstance(data, list):
        return out
    for entry in data[:MAX_ENTRIES_PER_FEED]:
        if not isinstance(entry, dict):
            continue
        url = entry.get("id") or entry.get("url") or ""
        if isinstance(url, str):
            h = _valid_host(url)
            if h:
                out.hosts.add(h)
    return out


def _parse_yaml_url_list(body: str) -> ParsedFeed:
    """CryptoScamDB uses a YAML file with lines like `- id: example.com`.

    We parse without a YAML dep — regex line extraction is enough for
    the simple schema they use in the blacklist file.
    """
    out = ParsedFeed()
    # Match `- id: value`, `- name: value`, or bare `- value`
    for line in body.splitlines()[:MAX_ENTRIES_PER_FEED * 2]:
        line = line.strip()
        if not line.startswith("-"):
            continue
        # Try each common shape
        for prefix in ("- id:", "- name:", "- url:", "-"):
            if line.startswith(prefix):
                value = line[len(prefix):].strip().strip('"').strip("'")
                if value:
                    h = _valid_host(value)
                    if h:
                        out.hosts.add(h)
                        break
    return out


_PARSERS = {
    "json_string_list": _parse_json_string_list,
    "mew_darklist": _parse_mew_darklist,
    "yaml_url_list": _parse_yaml_url_list,
}


# ---- Fetcher ------------------------------------------------------------
@dataclass(slots=True)
class FeedResult:
    name: str
    url: str
    ok: bool
    parsed: ParsedFeed
    error: str | None = None
    fetched_bytes: int = 0


async def _fetch_one(
    session: aiohttp.ClientSession,
    name: str,
    url: str,
    parser_key: str,
) -> FeedResult:
    parser = _PARSERS.get(parser_key)
    if parser is None:
        return FeedResult(name, url, False, ParsedFeed(),
                          error=f"unknown parser {parser_key!r}")
    try:
        timeout = aiohttp.ClientTimeout(total=FEED_TIMEOUT)
        async with session.get(url, timeout=timeout) as resp:
            if resp.status != 200:
                return FeedResult(
                    name, url, False, ParsedFeed(),
                    error=f"HTTP {resp.status}",
                )
            body = await resp.text(errors="ignore")
    except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as exc:
        return FeedResult(name, url, False, ParsedFeed(), error=str(exc))
    parsed = parser(body)
    return FeedResult(
        name=name, url=url, ok=True, parsed=parsed,
        fetched_bytes=len(body.encode("utf-8", errors="ignore")),
    )


async def refresh_intel_feed(
    feeds: Iterable[tuple[str, str, str]] = DEFAULT_FEEDS,
    cache_path: Path = DEFAULT_CACHE_PATH,
    verify_tls: bool = True,
) -> tuple[ParsedFeed, list[FeedResult]]:
    """Fetch every feed, merge, and write to the local cache.

    Returns the merged intel and a per-feed diagnostic list so the CLI
    can report which sources succeeded / failed.
    """
    connector = aiohttp.TCPConnector(ssl=verify_tls, limit=len(list(feeds)))
    merged = ParsedFeed()
    results: list[FeedResult] = []
    async with aiohttp.ClientSession(
        connector=connector,
        headers={"User-Agent": "SentinelScan/2.1 IntelFeedRefresher"},
    ) as session:
        gathered = await asyncio.gather(*(
            _fetch_one(session, name, url, key)
            for name, url, key in feeds
        ))
    for r in gathered:
        results.append(r)
        merged.merge(r.parsed)

    cache_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "refreshed_at": int(time.time()),
        "feeds": [
            {
                "name": r.name, "url": r.url, "ok": r.ok,
                "error": r.error, "bytes": r.fetched_bytes,
                "hosts": len(r.parsed.hosts),
                "eth": len(r.parsed.eth_addresses),
                "sol": len(r.parsed.sol_addresses),
            }
            for r in results
        ],
        "merged": merged.to_dict(),
    }
    cache_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return merged, results


def load_cached_intel(cache_path: Path = DEFAULT_CACHE_PATH) -> ParsedFeed | None:
    """Load previously-refreshed intel from disk, or None if unavailable."""
    if not cache_path.exists():
        return None
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return None
    merged = data.get("merged")
    if not isinstance(merged, dict):
        return None
    return ParsedFeed.from_dict(merged)


def cache_age_seconds(cache_path: Path = DEFAULT_CACHE_PATH) -> float | None:
    if not cache_path.exists():
        return None
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return None
    ts = data.get("refreshed_at")
    if not isinstance(ts, int):
        return None
    return max(0.0, time.time() - ts)
