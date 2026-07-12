"""Import browser HAR captures into safe, normalized behavioral records.

The importer is intentionally offline.  It never sends requests.  It strips
cookies, authorization values, wallet-like identifiers and token-shaped data
before writing output that may be committed or shared with an AI assistant.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

JWT_RE = re.compile(r"\beyJ[a-zA-Z0-9_-]{20,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\b")
EVM_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
SOL_RE = re.compile(r"(?<![1-9A-HJ-NP-Za-km-z])[1-9A-HJ-NP-Za-km-z]{32,44}(?![1-9A-HJ-NP-Za-km-z])")
SENSITIVE_HEADERS = {"authorization", "cookie", "set-cookie", "x-api-key", "x-route-key"}
SENSITIVE_KEYS = {
    "access_token", "refresh_token", "token", "trade_token", "signature",
    "private_key", "secret", "password", "nonce", "txn_id",
}
IDENTITY_KEYS = {"wallet", "wallet_address", "from_address", "address", "user_id", "device_id", "client_id", "father_id"}


class Redactor:
    def __init__(self) -> None:
        self._labels: dict[tuple[str, str], str] = {}
        self._counts: dict[str, int] = {}

    def label(self, kind: str, value: str) -> str:
        key = (kind, value)
        if key not in self._labels:
            self._counts[kind] = self._counts.get(kind, 0) + 1
            self._labels[key] = f"<{kind.upper()}_{self._counts[kind]}>"
        return self._labels[key]

    def scalar(self, value: Any, key: str = "") -> Any:
        if not isinstance(value, str):
            return value
        lk = key.lower()
        if lk in SENSITIVE_KEYS:
            return self.label(lk, value)
        if lk in IDENTITY_KEYS:
            return self.label(lk, value)
        value = JWT_RE.sub(lambda m: self.label("jwt", m.group(0)), value)
        value = EVM_RE.sub(lambda m: self.label("evm_wallet", m.group(0).lower()), value)
        value = SOL_RE.sub(lambda m: self.label("sol_wallet", m.group(0)), value)
        return value

    def walk(self, obj: Any, key: str = "") -> Any:
        if isinstance(obj, dict):
            return {k: self.walk(v, k) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.walk(v, key) for v in obj]
        return self.scalar(obj, key)


def _decode_json(text: str | None) -> Any:
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return text[:4096]


def _headers(items: list[dict[str, Any]], redactor: Redactor) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items or []:
        name = str(item.get("name", "")).lower()
        if not name:
            continue
        value = str(item.get("value", ""))
        out[name] = "<REDACTED>" if name in SENSITIVE_HEADERS else redactor.scalar(value, name)
    return out


def import_har(path: Path) -> dict[str, Any]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    redactor = Redactor()
    records: list[dict[str, Any]] = []
    for entry in raw.get("log", {}).get("entries", []):
        req = entry.get("request", {})
        resp = entry.get("response", {})
        parts = urlsplit(req.get("url", ""))
        post = req.get("postData", {}) or {}
        body = _decode_json(post.get("text"))
        response_body = _decode_json((resp.get("content", {}) or {}).get("text"))
        records.append({
            "method": req.get("method"),
            "origin": f"{parts.scheme}://{parts.netloc}" if parts.netloc else "",
            "path": parts.path,
            "query": redactor.walk(dict(parse_qsl(parts.query, keep_blank_values=True))),
            "request_headers": _headers(req.get("headers", []), redactor),
            "request_body": redactor.walk(body),
            "status": resp.get("status"),
            "response_headers": _headers(resp.get("headers", []), redactor),
            "response_body": redactor.walk(response_body),
            "time_ms": entry.get("time"),
        })
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return {"source_sha256": digest, "records": records, "record_count": len(records)}


def records_from_har(payload: dict[str, Any] | list[dict[str, Any]] | Path) -> list[dict[str, Any]]:
    """Adapt ``import_har`` output into ContractRegistry.ingest input shape.

    Accepts one of:

    * a dict returned by :func:`import_har` (``{"records": [...]}``);
    * a raw list of records already produced by :func:`import_har`;
    * a filesystem :class:`~pathlib.Path` pointing at a raw HAR file, in
      which case :func:`import_har` is invoked internally.

    Output records use ``response_status`` (not ``status``), fold ``origin``
    and ``path`` into a single ``url`` field, and preserve ``request_headers``,
    ``request_body``, ``response_body`` unchanged. Each record receives a
    stable ``source_id`` derived from its index so downstream ranking can
    trace back to the original HAR entry.

    No network I/O. Values remain redactor-labeled from :func:`import_har`.
    """
    if isinstance(payload, Path):
        payload = import_har(payload)
    if isinstance(payload, dict):
        raw_records = payload.get("records") or []
    else:
        raw_records = list(payload or [])

    adapted: list[dict[str, Any]] = []
    for index, record in enumerate(raw_records):
        origin = record.get("origin") or ""
        path = record.get("path") or ""
        url = f"{origin}{path}" if origin else path
        adapted.append({
            "method": record.get("method"),
            "url": url,
            "path": path,
            "response_status": record.get("status"),
            "request_headers": record.get("request_headers") or {},
            "request_body": record.get("request_body"),
            "response_body": record.get("response_body"),
            "source_id": f"har#{index}",
        })
    return adapted


def sanitize_har_to_file(source: Path, destination: Path) -> dict[str, Any]:
    """Read a raw HAR, redact it, and write the sanitized artifact to disk.

    Returns the same payload :func:`import_har` produces. The destination
    directory is created if needed. No credentials or wallet-shaped values
    survive :func:`import_har`; callers must still refrain from committing
    the raw source HAR to source control — that's what :data:`.gitignore`
    is for.
    """
    payload = import_har(source)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    return payload


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("har", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    result = sanitize_har_to_file(args.har, args.out)
    print(f"wrote {result['record_count']} redacted records to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
