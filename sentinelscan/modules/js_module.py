"""JS + asset harvester. Downloads root HTML, inline scripts, external JS, source maps."""
from __future__ import annotations

import asyncio
from typing import Any
from urllib.parse import urljoin

from bs4 import BeautifulSoup

from ..findings import Finding, FindingBucket, Severity
from ..http_client import fetch


async def _fetch_text(session, url: str) -> str | None:
    result = await fetch(session, url)
    if not result:
        return None
    status, _headers, body, _ = result
    if status != 200 or not body:
        return None
    try:
        return body.decode("utf-8", errors="replace")
    except Exception:
        return None



async def harvest(target: str, session, bucket: FindingBucket) -> dict[str, Any]:
    """Return dict with:
        - root_html: str
        - text: {url: content} for HTML, inline scripts, external JS, source maps.
    """
    assets: dict[str, Any] = {"root_html": "", "text": {}}
    result = await fetch(session, target)
    if not result:
        return assets
    status, _headers, body, final = result
    if status != 200:
        return assets
    html = body.decode("utf-8", errors="replace")
    assets["root_html"] = html
    assets["text"][final] = html

    try:
        soup = BeautifulSoup(html, "lxml")
    except Exception:
        soup = BeautifulSoup(html, "html.parser")

    external_scripts: list[str] = []
    inline_count = 0
    for tag in soup.find_all("script"):
        src = tag.get("src")
        if src:
            external_scripts.append(urljoin(final + "/", src))
        else:
            inner = tag.string or "".join(str(c) for c in tag.contents)
            if inner and inner.strip():
                assets["text"][f"{final}#inline:{inline_count}"] = str(inner)
                inline_count += 1

    for tag in soup.find_all("link"):
        rel = " ".join(tag.get("rel") or []).lower()
        as_attr = (tag.get("as") or "").lower()
        if "modulepreload" in rel or ("preload" in rel and as_attr == "script"):
            href = tag.get("href")
            if href:
                external_scripts.append(urljoin(final + "/", href))



    seen: set[str] = set()
    fetch_targets: list[str] = []
    for url in external_scripts:
        if url in seen:
            continue
        seen.add(url)
        fetch_targets.append(url)

    sem = asyncio.Semaphore(8)

    async def grab(url: str) -> tuple[str, str | None]:
        async with sem:
            return url, await _fetch_text(session, url)

    fetched = await asyncio.gather(*(grab(u) for u in fetch_targets))
    for url, text in fetched:
        if text is None:
            continue
        assets["text"][url] = text

        # Source map exposure — inspect the trailing sourceMappingURL directive
        tail = "\n".join(text.splitlines()[-8:])
        if "sourceMappingURL=" in tail:
            idx = tail.find("sourceMappingURL=") + len("sourceMappingURL=")
            map_ref = tail[idx:].strip().rstrip("*/").split()[0].strip()
            if map_ref and not map_ref.startswith("data:"):
                map_url = urljoin(url, map_ref)
                map_text = await _fetch_text(session, map_url)
                if map_text and '"sources"' in map_text:
                    bucket.add(Finding(
                        module="assets.sourcemap",
                        severity=Severity.MEDIUM,
                        title="JavaScript source map exposed",
                        target=map_url,
                        detail=(
                            f"Source map for {url} is publicly reachable. This "
                            "exposes original source paths, comments, and often "
                            "developer notes / API endpoint patterns."
                        ),
                        remediation=(
                            "Strip sourceMappingURL comments from production builds, "
                            "or serve maps only from a private artifact store."
                        ),
                    ))
                    assets["text"][map_url] = map_text

    return assets
