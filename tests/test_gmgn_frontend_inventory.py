import json
from pathlib import Path

import pytest

from research.gmgn.twin.frontend_inventory import (
    endpoints_from_bundle_grep,
    endpoints_from_paths,
)


def _bundle_grep_payload():
    return {
        "generated_at": 0,
        "bundles_scanned": 3,
        "per_literal": {
            "verify_wallet_signature": [
                {
                    "bundle": "https://gmgn.ai/_next/static/chunks/main.js",
                    "hit_count": 2,
                    "windows": [
                        "window snippet A around verify_wallet_signature",
                        "window snippet B around verify_wallet_signature",
                    ],
                }
            ],
            "bind_wallet": [],
        },
        "per_prefix": {
            "/account/mfa/txn/v1/": [
                "/account/mfa/txn/v1/create_bind_txn",
                "/account/mfa/txn/v1/verify_wallet_signature",
                "/account/mfa/txn/v1/prepare_bind",
            ],
            "/account/": [
                "/account/refresh_access_token",
                "/account/mfa/txn/v1/verify_wallet_signature",
            ],
            "/tapi/v1/router/": [],
        },
    }


def test_endpoints_from_bundle_grep_returns_unique_paths_with_provenance():
    result = endpoints_from_bundle_grep(_bundle_grep_payload())
    paths = [r["path"] for r in result]
    # Uniqueness across the whole result, regardless of prefix grouping.
    assert len(paths) == len(set(paths))
    assert "/account/refresh_access_token" in paths
    assert "/account/mfa/txn/v1/verify_wallet_signature" in paths
    # Deterministic ordering — same input, same order.
    again = [r["path"] for r in endpoints_from_bundle_grep(_bundle_grep_payload())]
    assert paths == again


def test_endpoints_from_bundle_grep_dedupes_across_prefixes():
    result = endpoints_from_bundle_grep(_bundle_grep_payload())
    verify = next(r for r in result if r["path"] == "/account/mfa/txn/v1/verify_wallet_signature")
    # This path appears under both /account/ and /account/mfa/txn/v1/;
    # provenance must reflect both source prefixes.
    assert "bundle_grep:/account/" in verify["source_id"]
    assert "bundle_grep:/account/mfa/txn/v1/" in verify["source_id"]


def test_endpoints_from_bundle_grep_marks_method_unknown():
    for record in endpoints_from_bundle_grep(_bundle_grep_payload()):
        assert record["method"] == "UNKNOWN"
        assert record["request_keys"] == ()


def test_endpoints_from_bundle_grep_reads_from_path(tmp_path):
    payload_path = tmp_path / "bundle_grep.json"
    payload_path.write_text(json.dumps(_bundle_grep_payload()), encoding="utf-8")
    from_dict = endpoints_from_bundle_grep(_bundle_grep_payload())
    from_path = endpoints_from_bundle_grep(payload_path)
    from_str = endpoints_from_bundle_grep(str(payload_path))
    assert from_dict == from_path == from_str


def test_endpoints_from_bundle_grep_include_windows_attaches_literal_context():
    result = endpoints_from_bundle_grep(_bundle_grep_payload(), include_windows=True)
    verify = next(r for r in result if r["path"].endswith("verify_wallet_signature"))
    assert "literal_windows" in verify
    assert any("verify_wallet_signature" in w for w in verify["literal_windows"])


def test_endpoints_from_bundle_grep_ignores_empty_prefixes():
    payload = _bundle_grep_payload()
    payload["per_prefix"]["/tapi/v1/router/"] = []
    result = endpoints_from_bundle_grep(payload)
    assert not any("router" in r["path"] for r in result)


def test_endpoints_from_bundle_grep_rejects_malformed_payload(tmp_path):
    # A wrong non-Mapping payload type raises TypeError.
    with pytest.raises(TypeError):
        endpoints_from_bundle_grep(42)  # type: ignore[arg-type]

    # A path-shaped string that doesn't resolve raises FileNotFoundError
    # from the underlying Path.read_text — surfaced verbatim rather than
    # swallowed, so pipelines fail loud.
    with pytest.raises(FileNotFoundError):
        endpoints_from_bundle_grep(tmp_path / "does-not-exist.json")


def test_endpoints_from_bundle_grep_rejects_wrong_per_prefix_shape():
    with pytest.raises(TypeError):
        endpoints_from_bundle_grep({"per_prefix": "should_be_a_mapping"})


def test_endpoints_from_paths_dedupes_and_preserves_source_id():
    result = endpoints_from_paths(
        ["/a/b", "/a/b", "/c/d", ""],
        source_id="manual",
    )
    assert [r["path"] for r in result] == ["/a/b", "/c/d"]
    for r in result:
        assert r["source_id"] == "manual"
        assert r["method"] == "UNKNOWN"


def test_bundle_grep_output_feeds_build_report_end_to_end():
    from research.gmgn.twin.research_orchestrator import ResearchInputs, build_report

    frontend = endpoints_from_bundle_grep(_bundle_grep_payload())
    report = build_report(
        ResearchInputs(frontend_endpoints=tuple(frontend)),
        top_n=10,
    ).to_dict()
    assert report["frontend_candidates"] == len(frontend)
    # Every frontend candidate must show up in the merged surface at
    # inferred_frontend confidence — never upgraded to observed.
    ranked_by_path = {c["path"]: c for c in report["ranked_candidates"]}
    assert "/account/refresh_access_token" in ranked_by_path
    assert ranked_by_path["/account/refresh_access_token"]["confidence"] == "inferred_frontend"
