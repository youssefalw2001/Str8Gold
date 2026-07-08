"""Parse HAR (HTTP Archive) exports from browser devtools / Burp.

Returns a normalized list of Request objects. Skips non-XHR/fetch assets
(images, css, fonts) which have no interesting parameters to mutate.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl


SKIP_MIMES = ("image/", "font/", "text/css", "video/", "audio/")
SKIP_EXTS = (".css", ".jpg", ".jpeg", ".png", ".gif", ".svg", ".woff",
             ".woff2", ".ttf", ".ico", ".mp4", ".webp")


@dataclass
class HarRequest:
    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    query_params: dict[str, str] = field(default_factory=dict)
    body_type: str = "none"   # "json" | "form" | "raw" | "none"
    body_raw: str = ""
    body_json: dict | None = None
    body_form: dict[str, str] = field(default_factory=dict)
    origin_url: str = ""

    def to_dict(self) -> dict:
        return {
            "method": self.method, "url": self.url,
            "headers": self.headers, "query": self.query_params,
            "body_type": self.body_type, "body_raw": self.body_raw,
            "body_json": self.body_json, "body_form": self.body_form,
        }


def parse_har(path: str | Path) -> list[HarRequest]:
    data = json.loads(Path(path).read_text())
    entries = data.get("log", {}).get("entries", [])
    out: list[HarRequest] = []
    for e in entries:
        req = e.get("request") or {}
        method = (req.get("method") or "GET").upper()
        url = req.get("url") or ""
        if _should_skip(url, e.get("response", {}).get("content", {}).get("mimeType", "")):
            continue
        headers = {h["name"]: h["value"] for h in req.get("headers", [])}
        query = {}
        for q in req.get("queryString", []) or []:
            query[q["name"]] = q["value"]
        pd = req.get("postData") or {}
        body_raw = pd.get("text") or ""
        mime = (pd.get("mimeType") or "").lower()
        body_type = "none"
        body_json = None
        body_form: dict[str, str] = {}
        if body_raw:
            if "json" in mime or body_raw.strip().startswith(("{", "[")):
                try:
                    body_json = json.loads(body_raw)
                    body_type = "json"
                except json.JSONDecodeError:
                    body_type = "raw"
            elif "form-urlencoded" in mime:
                body_form = dict(parse_qsl(body_raw, keep_blank_values=True))
                body_type = "form"
            else:
                body_type = "raw"
        out.append(HarRequest(
            method=method, url=url, headers=headers, query_params=query,
            body_type=body_type, body_raw=body_raw, body_json=body_json,
            body_form=body_form,
        ))
    return out


def _should_skip(url: str, mime: str) -> bool:
    url_l = url.lower().split("?")[0]
    if any(url_l.endswith(ext) for ext in SKIP_EXTS):
        return True
    if any(mime.lower().startswith(s) for s in SKIP_MIMES):
        return True
    return False
