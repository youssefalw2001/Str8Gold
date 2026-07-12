"""Frontend-inventory adapters for the offline twin.

Turns the output of client-side reconnaissance tools into the
``frontend_endpoints`` shape that :class:`ResearchInputs` expects.

Supported inputs:

* :func:`endpoints_from_bundle_grep` — reads the JSON emitted by
  ``research/gmgn/bundle_grep.py``. Each path enumerated under a
  known prefix becomes one frontend candidate, tagged with the
  bundle source and the prefix that captured it. HTTP method
  information is unavailable at the client-side call-site level;
  candidates are stamped as ``UNKNOWN`` and downstream ranking
  handles the missing method gracefully.

* :func:`endpoints_from_paths` — plain path list adapter for callers
  that produce endpoint inventories via other means (webpack stats,
  AST walkers, source-map traces, or manual annotation).

This module never invokes bundle_grep and has no network dependency.
It only interprets already-produced JSON or plain path lists.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable, Mapping


def endpoints_from_bundle_grep(
    payload: "Mapping[str, Any] | Path | str | Any",
    *,
    include_windows: bool = False,
) -> list[dict[str, Any]]:
    """Adapt bundle_grep output into ``frontend_endpoints``.

    ``payload`` may be:

    * a :class:`~pathlib.Path` (or ``str`` path) pointing at a
      bundle_grep JSON file;
    * the parsed dict itself, matching bundle_grep's schema:
      ``{"per_prefix": {"/prefix/": ["path1", "path2", ...], ...},
      "per_literal": {...}}``.

    Returns a list of endpoint records, one per unique path per
    prefix (deduplicated across prefixes), each carrying:

    * ``method`` — always ``"UNKNOWN"`` (bundle_grep does not
      extract HTTP methods from client call sites);
    * ``path`` — the extracted path literal;
    * ``request_keys`` — empty tuple (unknown at this stage);
    * ``source_id`` — a stable string of the form
      ``"bundle_grep:<prefix>"`` to preserve provenance.

    When ``include_windows`` is True, any ``per_literal`` window
    snippets whose literal appears in a path also travel through as
    a ``literal_windows`` field for downstream tooling. The
    ``request_keys`` field is not populated from window contents
    because the extraction is heuristic and would leak
    non-request keywords into the ranker.
    """
    if isinstance(payload, (str, Path)):
        payload = json.loads(Path(payload).read_text(encoding="utf-8"))
    elif not isinstance(payload, Mapping):
        raise TypeError("bundle_grep payload must be a Mapping, Path, or path string")

    per_prefix = payload.get("per_prefix") or {}
    if not isinstance(per_prefix, Mapping):
        raise TypeError("bundle_grep 'per_prefix' must be a mapping of prefix -> list[str]")

    literal_windows: dict[str, list[str]] = {}
    if include_windows:
        for literal, entries in (payload.get("per_literal") or {}).items():
            snippets: list[str] = []
            for entry in entries or []:
                for window in entry.get("windows") or []:
                    snippets.append(window)
            if snippets:
                literal_windows[str(literal)] = snippets

    seen: dict[str, dict[str, Any]] = {}
    for prefix, paths in per_prefix.items():
        if not isinstance(paths, Iterable):
            continue
        for path in paths:
            path_str = str(path)
            if not path_str:
                continue
            record = seen.get(path_str)
            if record is None:
                record = {
                    "method": "UNKNOWN",
                    "path": path_str,
                    "request_keys": (),
                    "source_id": f"bundle_grep:{prefix}",
                }
                if include_windows:
                    matches = [
                        window
                        for literal, windows in literal_windows.items()
                        if literal in path_str
                        for window in windows
                    ]
                    if matches:
                        record["literal_windows"] = matches
                seen[path_str] = record
            else:
                # Preserve the first prefix that surfaced the path; still
                # accumulate any additional prefix hits for provenance.
                existing = str(record.get("source_id", ""))
                new_source = f"bundle_grep:{prefix}"
                if new_source not in existing.split("|"):
                    record["source_id"] = f"{existing}|{new_source}"

    # Deterministic ordering — sort by (prefix-of-first-source, path) so
    # ranker downstream sees a stable input regardless of dict insertion.
    return sorted(seen.values(), key=lambda r: (str(r.get("source_id", "")), r["path"]))


def endpoints_from_paths(paths: Iterable[str], *, source_id: str = "frontend_inventory") -> list[dict[str, Any]]:
    """Wrap a plain list of paths as ``frontend_endpoints`` records.

    Useful when the inventory came from manual annotation, a webpack
    stats file, or any adapter that only produces path strings.
    """
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for path in paths:
        path_str = str(path)
        if not path_str or path_str in seen:
            continue
        seen.add(path_str)
        out.append({
            "method": "UNKNOWN",
            "path": path_str,
            "request_keys": (),
            "source_id": source_id,
        })
    return out
