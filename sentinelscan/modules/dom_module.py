"""DOM security surface: SRI, iframe sandboxing, postMessage handlers, inline handlers."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from ..findings import Finding, FindingBucket, Severity


_POSTMSG_HANDLER = re.compile(
    r"addEventListener\s*\(\s*['\"]message['\"]\s*,\s*"
    r"(?:function[^{]*\{|[^,)]+=>\s*\{|\w+)"
)
_POSTMSG_ORIGIN_CHECK = re.compile(r"\.origin\s*(?:==|===|!=|!==)")


async def run(
    target: str, session, bucket: FindingBucket, assets: dict[str, Any],
) -> None:
    html = assets.get("root_html") or ""
    if not html:
        return
    try:
        soup = BeautifulSoup(html, "lxml")
    except Exception:
        soup = BeautifulSoup(html, "html.parser")

    parsed_target = urlparse(target)
    target_host = (parsed_target.hostname or "").lower()

    # 1) Subresource Integrity on external scripts and stylesheets
    # v2.2.1: Skip origins where SRI is either impractical or meaningless
    _SRI_SKIP_HOSTS = frozenset({
        # Same-platform CDNs (site loads its own code from its own host)
        "framerusercontent.com",
        "github.githubassets.com",
        # Dynamic content where SRI cannot work (content changes per request)
        "www.googletagmanager.com",
        "googletagmanager.com",
        # Google infrastructure (hardened, not a realistic attack vector)
        "fonts.googleapis.com",
        "fonts.gstatic.com",
        "ajax.googleapis.com",
        "www.gstatic.com",
    })

    for tag in soup.find_all(["script", "link"]):
        src = tag.get("src") or tag.get("href")
        if not src:
            continue
        full = urljoin(target + "/", src)
        parsed = urlparse(full)
        if not parsed.hostname or parsed.hostname.lower() == target_host:
            continue
        # Skip origins where SRI is not meaningful
        if parsed.hostname.lower() in _SRI_SKIP_HOSTS:
            continue
        if tag.name == "link":
            rel = " ".join(tag.get("rel") or []).lower()
            if "stylesheet" not in rel and "modulepreload" not in rel:
                continue
        integrity = tag.get("integrity")
        crossorigin = tag.get("crossorigin")
        if not integrity:
            bucket.add(Finding(
                module="dom.sri",
                severity=Severity.MEDIUM,
                title=f"External {tag.name} without Subresource Integrity",
                target=target,
                detail=f"External asset `{full}` loaded without an `integrity=` attribute.",
                evidence=str(tag)[:400],
                remediation=(
                    "Add `integrity=\"sha384-...\"` and `crossorigin=\"anonymous\"` to "
                    "external <script>/<link> tags. Self-host critical bundles when possible."
                ),
                references=(
                    "https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity",
                ),
            ))
        elif not crossorigin:
            bucket.add(Finding(
                module="dom.sri",
                severity=Severity.LOW,
                title="SRI present but crossorigin attribute missing",
                target=target,
                detail=f"`integrity` set on {full} but `crossorigin` attribute is missing.",
            ))

    # 2) Iframes without sandbox
    for tag in soup.find_all("iframe"):
        src = tag.get("src") or ""
        sandbox = tag.get("sandbox")
        if src and sandbox is None:
            bucket.add(Finding(
                module="dom.iframe",
                severity=Severity.MEDIUM,
                title="Iframe without sandbox attribute",
                target=target,
                detail=f"Iframe `{src}` has no sandbox attribute.",
                evidence=str(tag)[:300],
                remediation=(
                    "Add `sandbox=\"allow-scripts allow-same-origin\"` (or stricter) "
                    "unless the frame legitimately requires more permissions."
                ),
            ))

    # 3) Inline event handlers (XSS-friendly, breaks strict CSP)
    inline_handlers = [
        t for t in soup.find_all(True)
        if any(k.lower().startswith("on") for k in t.attrs.keys())
    ]
    if len(inline_handlers) > 3:
        bucket.add(Finding(
            module="dom.inline",
            severity=Severity.LOW,
            title=f"Inline event handlers present ({len(inline_handlers)} tags)",
            target=target,
            detail="Inline handlers break strict CSP and are a common XSS sink.",
            remediation="Move handlers to external scripts guarded by a strict CSP.",
        ))

    # 4) postMessage handlers without origin validation in aggregated JS
    for asset_url, content in assets.get("text", {}).items():
        if not isinstance(content, str) or not content:
            continue
        handlers = list(_POSTMSG_HANDLER.finditer(content))
        if not handlers:
            continue
        if not _POSTMSG_ORIGIN_CHECK.search(content):
            first = handlers[0]
            start = max(0, first.start() - 60)
            end = min(len(content), first.end() + 200)
            bucket.add(Finding(
                module="dom.postmessage",
                severity=Severity.HIGH,
                title="postMessage handler without origin validation",
                target=asset_url,
                detail=(
                    f"{len(handlers)} `message` listener(s) present in this asset "
                    "with no `event.origin` comparison detected — cross-window "
                    "messages from any origin will be trusted."
                ),
                evidence=content[start:end].replace("\n", " "),
                remediation=(
                    "Validate `event.origin` against an explicit allowlist before "
                    "reading `event.data`. For wallet UIs this is a common takeover vector."
                ),
            ))

    # 5) target="_blank" without rel="noopener"
    for tag in soup.find_all("a", target=True):
        if tag.get("target") != "_blank":
            continue
        rel = " ".join(tag.get("rel") or []).lower()
        if "noopener" not in rel:
            bucket.add(Finding(
                module="dom.tabnabbing",
                severity=Severity.LOW,
                title='target="_blank" without rel="noopener"',
                target=target,
                detail=f"Reverse tabnabbing vector: {tag.get('href', '')}",
                remediation='Add rel="noopener noreferrer" to all target="_blank" links.',
            ))
            break  # one finding is enough
