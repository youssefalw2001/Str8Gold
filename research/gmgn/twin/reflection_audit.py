"""Offline HAR reflection audit for XSS-candidate prioritization.

For each redacted HAR record produced by :func:`har_importer.import_har`,
this module checks whether a request-controlled input value re-appears
verbatim inside the response body. Reflections are categorized by the
surrounding response context (HTML body, script/inline JS, JSON string
value, JSON key) and by whether the reflected value shows signs of
server-side encoding.

Every result is a **hypothesis for mock-first testing**, not a
confirmation. The audit never sends network traffic, never generates
payloads, and never claims a live vulnerability. All input values it
inspects have already been passed through the HAR redactor, so no raw
credential, wallet, or JWT material is used in the analysis.

Usage
-----
>>> from research.gmgn.twin.har_importer import import_har
>>> from research.gmgn.twin.reflection_audit import audit_records
>>> payload = import_har(path_to_har)
>>> candidates = audit_records(payload["records"])

Downstream ranking is deterministic. Confirmation still requires the
attestation-gated harness that lives outside this framework.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Sequence


HTML_TYPES = ("text/html", "application/xhtml+xml", "text/xml", "application/xml")
JS_TYPES = ("application/javascript", "text/javascript", "application/x-javascript")
JSON_TYPES = ("application/json", "text/json")

# Values shorter than this are ignored — too common as substrings, too high
# a false-positive rate. GMGN uses 6-32 char identifiers/codes in practice.
MIN_VALUE_LENGTH = 4

# Redactor sentinels of the form <LABEL_N>. We ignore reflections of these
# because they are our sanitization artifacts, not real reflected input.
_REDACTOR_TOKEN = re.compile(r"^<[A-Z_]+_\d+>$")

# HTML-entity-encoding markers indicating the server escaped the value.
_HTML_ENCODED = re.compile(r"&(?:lt|gt|quot|amp|#\d+|#x[0-9a-fA-F]+);")

# URL-encoding markers.
_URL_ENCODED = re.compile(r"%[0-9a-fA-F]{2}")

# Script / event-handler markers that raise risk if reflection lands inside.
_SCRIPT_OPEN = re.compile(r"<\s*script\b", re.IGNORECASE)
_SCRIPT_CLOSE = re.compile(r"<\s*/\s*script\s*>", re.IGNORECASE)


@dataclass(frozen=True)
class ReflectionCandidate:
    """One request-input value reflected into one response body location."""

    source_id: str
    method: str
    path: str
    response_content_type: str
    reflected_from: str          # "query" | "body" | "path" | "header"
    reflected_param: str         # e.g. "search", "invite_code", "wallet_address"
    reflection_context: str      # "html_body" | "script_body" | "json_string" | "json_key" | "other"
    encoded: bool                # True when the reflected value shows server-side encoding
    auth_observed: bool
    score: int
    tier: str
    reasons: tuple[str, ...]
    safe_controlled_test: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "method": self.method,
            "path": self.path,
            "response_content_type": self.response_content_type,
            "reflected_from": self.reflected_from,
            "reflected_param": self.reflected_param,
            "reflection_context": self.reflection_context,
            "encoded": self.encoded,
            "auth_observed": self.auth_observed,
            "score": self.score,
            "tier": self.tier,
            "reasons": list(self.reasons),
            "safe_controlled_test": self.safe_controlled_test,
        }


def _headers_lower(headers: Mapping[str, Any] | None) -> dict[str, str]:
    if not headers:
        return {}
    return {str(k).lower(): str(v) for k, v in headers.items()}


def _content_type(response_headers: Mapping[str, Any] | None) -> str:
    headers = _headers_lower(response_headers)
    return headers.get("content-type", "").split(";")[0].strip().lower()


def _flatten_inputs(record: Mapping[str, Any]) -> list[tuple[str, str, str]]:
    """Extract (source, param_name, value_string) triples from request side."""
    out: list[tuple[str, str, str]] = []

    for key, value in (record.get("query") or {}).items():
        for candidate in _stringify(value):
            out.append(("query", str(key), candidate))

    body = record.get("request_body")
    for key, value in _walk_body(body):
        out.append(("body", key, value))

    path = record.get("path") or ""
    for segment in path.split("/"):
        if segment:
            out.append(("path", "segment", segment))

    request_headers = record.get("request_headers") or {}
    for key, value in request_headers.items():
        lk = str(key).lower()
        if lk in {"user-agent", "referer", "origin", "x-forwarded-for"}:
            for candidate in _stringify(value):
                out.append(("header", lk, candidate))

    filtered: list[tuple[str, str, str]] = []
    for source, name, value in out:
        if len(value) < MIN_VALUE_LENGTH:
            continue
        if _REDACTOR_TOKEN.match(value):
            continue
        filtered.append((source, name, value))
    return filtered


def _stringify(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (str, int, float)):
        return [str(value)]
    if isinstance(value, list):
        collected: list[str] = []
        for item in value:
            collected.extend(_stringify(item))
        return collected
    return []


def _walk_body(body: Any, prefix: str = "") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(body, Mapping):
        for key, value in body.items():
            child = f"{prefix}.{key}" if prefix else str(key)
            out.extend(_walk_body(value, child))
    elif isinstance(body, list):
        for index, item in enumerate(body):
            child = f"{prefix}[{index}]"
            out.extend(_walk_body(item, child))
    elif isinstance(body, (str, int, float)):
        out.append((prefix or "body", str(body)))
    return out


def _response_text(response_body: Any) -> str | None:
    if response_body is None:
        return None
    if isinstance(response_body, str):
        return response_body
    try:
        import json

        return json.dumps(response_body, separators=(",", ":"), sort_keys=False)
    except (TypeError, ValueError):
        return None


def _reflection_context(response_text: str, value: str, content_type: str) -> str:
    idx = response_text.find(value)
    if idx < 0:
        return "other"
    if content_type in JSON_TYPES:
        # Determine whether the value sits inside a JSON string literal or as
        # a bare JSON key. This is a heuristic — the JSON has already been
        # re-serialized so quoting is canonical.
        prefix = response_text[max(0, idx - 8):idx]
        suffix = response_text[idx + len(value):idx + len(value) + 3]
        if prefix.endswith('"') and (suffix.startswith('":') or suffix.startswith('" :')):
            return "json_key"
        if prefix.endswith('"') or prefix.endswith("\\\""):
            return "json_string"
        return "other"
    if content_type in JS_TYPES:
        return "script_body"
    if content_type in HTML_TYPES:
        # Consider the value inside a <script>...</script> block as script context.
        before = response_text[:idx]
        last_open = max(_iter_finditer(_SCRIPT_OPEN, before))
        last_close = max(_iter_finditer(_SCRIPT_CLOSE, before))
        if last_open > last_close:
            return "script_body"
        return "html_body"
    return "other"


def _iter_finditer(pattern: "re.Pattern[str]", text: str) -> Iterable[int]:
    yield -1
    for match in pattern.finditer(text):
        yield match.start()


def _encoding_signal(response_text: str, value: str) -> bool:
    idx = response_text.find(value)
    if idx < 0:
        return False
    window = response_text[max(0, idx - 24):idx + len(value) + 24]
    return bool(_HTML_ENCODED.search(window) or _URL_ENCODED.search(window))


def _score(context: str, encoded: bool, auth_observed: bool) -> tuple[int, list[str]]:
    reasons: list[str] = []
    score = 20
    reasons.append("Request input reflects verbatim into the response body.")

    if context == "script_body":
        score += 45
        reasons.append("Reflection lands inside a <script> or JS response context.")
    elif context == "html_body":
        score += 30
        reasons.append("Reflection lands inside an HTML response body.")
    elif context == "json_string":
        score += 8
        reasons.append("Reflection lands inside a JSON string value.")
    elif context == "json_key":
        score += 2
        reasons.append("Reflection lands as a JSON key; low direct XSS risk absent client-side rendering.")
    else:
        score += 0
        reasons.append("Reflection context is not HTML/JS/JSON — treat as low priority.")

    if encoded:
        score -= 25
        reasons.append("Reflected value shows HTML- or URL-encoding markers nearby — server likely escapes.")
    if auth_observed:
        score += 5
        reasons.append("Endpoint requires authentication in observed traffic.")

    score = max(0, min(score, 100))
    return score, reasons


def _tier(score: int) -> str:
    if score >= 60:
        return "critical-review"
    if score >= 40:
        return "high"
    if score >= 20:
        return "medium"
    return "low"


def _safe_test(context: str, source: str, param: str) -> str:
    if context == "script_body":
        return (
            "Under a hardened mock, replace the reflected value with a "
            "quote-and-tag terminator sentinel and verify the mock response "
            "escapes it. Never send crafted payloads to the live target — "
            "this class only earns a live confirmation slot after the mock "
            "reproduces the escape failure and the attestation-gated harness "
            "on the confirmation branch runs a controlled two-account test."
        )
    if context == "html_body":
        return (
            "Under a hardened mock, replace the reflected value with a "
            "canary of HTML meta-characters and verify entity encoding in "
            "the mock response. Live confirmation follows the standard "
            "attestation-gated flow."
        )
    if context in {"json_string", "json_key"}:
        return (
            "Confirm the client-side sink for this JSON field. If the field "
            "is rendered by a template without escaping, promote to "
            "html_body class; otherwise this remains a low-priority "
            "hypothesis."
        )
    return "Collect a richer response sample before designing any controlled test."


def audit_record(record: Mapping[str, Any]) -> list[ReflectionCandidate]:
    """Emit reflection candidates for a single HAR record.

    ``record`` is one entry from :func:`har_importer.import_har`'s
    ``records`` list. The redactor has already replaced credentials.
    """
    response_text = _response_text(record.get("response_body"))
    if not response_text:
        return []
    content_type = _content_type(record.get("response_headers"))
    inputs = _flatten_inputs(record)
    auth_observed = _has_auth_header(record.get("request_headers"))
    source_id = str(record.get("source_id") or record.get("path") or "record")

    seen: set[tuple[str, str, str]] = set()
    candidates: list[ReflectionCandidate] = []
    for source, name, value in inputs:
        if value not in response_text:
            continue
        context = _reflection_context(response_text, value, content_type)
        encoded = _encoding_signal(response_text, value)
        dedupe_key = (source, name, context)
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)
        score, reasons = _score(context, encoded, auth_observed)
        candidates.append(
            ReflectionCandidate(
                source_id=source_id,
                method=str(record.get("method") or "UNKNOWN").upper(),
                path=str(record.get("path") or "/"),
                response_content_type=content_type or "unknown",
                reflected_from=source,
                reflected_param=name,
                reflection_context=context,
                encoded=encoded,
                auth_observed=auth_observed,
                score=score,
                tier=_tier(score),
                reasons=tuple(reasons),
                safe_controlled_test=_safe_test(context, source, name),
            )
        )
    return candidates


def audit_records(records: Iterable[Mapping[str, Any]]) -> list[ReflectionCandidate]:
    """Emit reflection candidates for a batch of HAR records, ranked."""
    collected: list[ReflectionCandidate] = []
    for record in records:
        collected.extend(audit_record(record))
    collected.sort(key=lambda item: (-item.score, item.path, item.reflected_param))
    return collected


def _has_auth_header(headers: Mapping[str, Any] | None) -> bool:
    lowered = _headers_lower(headers)
    if "authorization" in lowered:
        return True
    if "cookie" in lowered:
        return True
    if "x-api-key" in lowered:
        return True
    return False


def summary(candidates: Sequence[ReflectionCandidate]) -> dict[str, Any]:
    """Aggregate counts + top candidates for inclusion in a research report."""
    by_tier: dict[str, int] = {"critical-review": 0, "high": 0, "medium": 0, "low": 0}
    by_context: dict[str, int] = {}
    encoded_count = 0
    for item in candidates:
        by_tier[item.tier] = by_tier.get(item.tier, 0) + 1
        by_context[item.reflection_context] = by_context.get(item.reflection_context, 0) + 1
        if item.encoded:
            encoded_count += 1
    return {
        "total_candidates": len(candidates),
        "by_tier": by_tier,
        "by_context": by_context,
        "encoded_reflections": encoded_count,
        "top": [item.to_dict() for item in candidates[:10]],
        "note": (
            "Reflection candidates are hypotheses for mock-first testing. "
            "This module never sends network traffic, never generates payloads, "
            "and never claims a live XSS. Confirmation requires the "
            "attestation-gated harness."
        ),
    }
