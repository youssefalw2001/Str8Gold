"""Build a confidence-labelled API contract registry from redacted HAR records.

The registry never treats absence of a field as proof that the field is invalid.
It records only observed shapes and keeps production observations separate from
frontend or synthetic inferences.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from hashlib import sha256
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlsplit

from .confidence import Confidence


JSON_SCALARS = (str, int, float, bool, type(None))


def _shape(value: Any) -> Any:
    """Return a deterministic structural type description."""
    if isinstance(value, dict):
        return {str(k): _shape(v) for k, v in sorted(value.items())}
    if isinstance(value, list):
        members = {_shape_key(_shape(v)): _shape(v) for v in value}
        return {"type": "array", "items": [members[k] for k in sorted(members)]}
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if value is None:
        return "null"
    return "string"


def _shape_key(value: Any) -> str:
    import json

    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _merge_shapes(left: Any, right: Any) -> Any:
    if left == right:
        return left
    if isinstance(left, dict) and isinstance(right, dict):
        if left.get("type") == "array" and right.get("type") == "array":
            merged = { _shape_key(v): v for v in left.get("items", []) }
            merged.update({_shape_key(v): v for v in right.get("items", [])})
            return {"type": "array", "items": [merged[k] for k in sorted(merged)]}
        keys = set(left) | set(right)
        return {
            key: _merge_shapes(left[key], right[key]) if key in left and key in right
            else {"optional": True, "shape": left.get(key, right.get(key))}
            for key in sorted(keys)
        }
    variants = {_shape_key(left): left, _shape_key(right): right}
    return {"one_of": [variants[k] for k in sorted(variants)]}


@dataclass
class EndpointContract:
    method: str
    path: str
    confidence: str = Confidence.OBSERVED_PRODUCTION.value
    observations: int = 0
    status_codes: set[int] = field(default_factory=set)
    query_keys: set[str] = field(default_factory=set)
    request_shape: Any = None
    response_shapes: dict[str, Any] = field(default_factory=dict)
    content_types: set[str] = field(default_factory=set)
    auth_observed: bool = False
    source_ids: set[str] = field(default_factory=set)

    @property
    def key(self) -> str:
        return f"{self.method.upper()} {self.path}"

    def observe(self, record: dict[str, Any]) -> None:
        self.observations += 1
        status = record.get("response_status")
        if isinstance(status, int):
            self.status_codes.add(status)
        headers = {str(k).lower(): str(v) for k, v in (record.get("request_headers") or {}).items()}
        self.auth_observed = self.auth_observed or "authorization" in headers
        content_type = headers.get("content-type")
        if content_type:
            self.content_types.add(content_type.split(";", 1)[0].strip())

        url = str(record.get("url") or record.get("request_url") or self.path)
        self.query_keys.update(k for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True))

        body = record.get("request_body")
        if body is not None:
            shape = _shape(body)
            self.request_shape = shape if self.request_shape is None else _merge_shapes(self.request_shape, shape)

        response = record.get("response_body")
        if response is not None:
            bucket = str(status) if status is not None else "unknown"
            shape = _shape(response)
            self.response_shapes[bucket] = (
                shape if bucket not in self.response_shapes
                else _merge_shapes(self.response_shapes[bucket], shape)
            )

        source = record.get("source_id") or record.get("id")
        if source:
            self.source_ids.add(str(source))

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        for key in ("status_codes", "query_keys", "content_types", "source_ids"):
            data[key] = sorted(data[key])
        data["key"] = self.key
        return data


class ContractRegistry:
    def __init__(self) -> None:
        self._contracts: dict[str, EndpointContract] = {}

    def ingest(self, records: Iterable[dict[str, Any]]) -> None:
        for record in records:
            method = str(record.get("method") or record.get("request_method") or "GET").upper()
            raw_url = str(record.get("url") or record.get("request_url") or "")
            path = str(record.get("path") or urlsplit(raw_url).path or "/")
            key = f"{method} {path}"
            contract = self._contracts.setdefault(key, EndpointContract(method=method, path=path))
            contract.observe(record)

    def get(self, method: str, path: str) -> EndpointContract | None:
        return self._contracts.get(f"{method.upper()} {path}")

    def to_dict(self) -> dict[str, Any]:
        contracts = [self._contracts[k].to_dict() for k in sorted(self._contracts)]
        digest = sha256(repr(contracts).encode()).hexdigest()
        return {
            "schema_version": 1,
            "contract_count": len(contracts),
            "digest_sha256": digest,
            "contracts": contracts,
        }
