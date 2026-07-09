"""hydra smoke tests — cover the pure-logic side of every module.

Anything that requires a live network target is skipped; the raw-socket
smuggle probe and the H2 downgrade probe are exercised only by their
payload-construction paths, not by actually opening sockets. That keeps
the test suite hermetic and fast.
"""
from __future__ import annotations

from urllib.parse import parse_qs, urlparse

import pytest

from hydra import cache_poison, deception, discovery, downgrade, param_cloak, smuggle
from hydra.orchestrator import RunConfig


# --- cache_poison ---------------------------------------------------------

def test_cache_poison_probes_cover_canonical_header_catalog():
    probes = cache_poison._make_probes()
    names = {p.header_name for p in probes}
    for expected in (
        "X-Forwarded-Host", "X-Original-URL", "X-Rewrite-URL",
        "X-Host", "Forwarded", "X-Backend-Server", "CF-Connecting-IP",
        "True-Client-IP", "X-Envoy-Original-URL",
    ):
        assert expected in names, f"missing canonical unkeyed header {expected}"


def test_cache_poison_marker_is_unique_per_probe():
    probes = cache_poison._make_probes()
    markers = [p.marker for p in probes]
    assert len(markers) == len(set(markers)), "markers must be unique per probe"


def test_cache_poison_bust_adds_cachebuster():
    original = "https://example.com/path?a=1"
    busted = cache_poison._bust(original)
    parsed = urlparse(busted)
    params = parse_qs(parsed.query)
    assert "_cb" in params, "cache-buster _cb missing"
    assert params["a"] == ["1"], "original params must be preserved"


def test_cache_poison_marker_reflection_body():
    reflected, where = cache_poison._marker_reflected(
        "hMARKER", "hello hMARKER world", {},
    )
    assert reflected is True
    assert where.startswith("body@")


def test_cache_poison_marker_reflection_header():
    reflected, where = cache_poison._marker_reflected(
        "hMARKER", "no marker here", {"X-Reflect": "hMARKER"},
    )
    assert reflected is True
    assert where == "header:X-Reflect"


def test_cache_poison_marker_no_reflection():
    reflected, _ = cache_poison._marker_reflected(
        "hMARKER", "clean body", {"X-Other": "clean"},
    )
    assert reflected is False


def test_cache_poison_forwarded_value_shape():
    p = cache_poison.PoisonProbe(
        header_name="Forwarded", header_value=cache_poison._build_value("forwarded", "abc123"),
        marker="abc123", kind="forwarded",
    )
    assert "for=" in p.header_value
    assert "host=" in p.header_value
    assert p.marker in p.header_value


# --- param_cloak ----------------------------------------------------------

def test_param_cloak_generates_all_variants():
    variants = param_cloak._variants_for_param("id", "42", "hydraM")
    labels = {v.label for v in variants}
    for expected_label in (
        "duplicate_id_end", "duplicate_id_start", "array_notation_id",
        "nullbyte_id", "semicolon_id", "tab_split_id", "newline_id",
        "comma_list_id", "case_toggle_id", "key_nullbyte_id",
    ):
        assert expected_label in labels


def test_param_cloak_variants_contain_marker():
    variants = param_cloak._variants_for_param("id", "safe", "hyMARK")
    for v in variants:
        assert "hyMARK" in v.query, f"marker missing from variant {v.label}"


# --- smuggle --------------------------------------------------------------

def test_smuggle_cl_te_probe_shape():
    p = smuggle._cl_te_probe("target.example", "/")
    assert p.variant == "CL.TE"
    # CL and TE must both be present
    payload = p.raw_payload.decode(errors="replace")
    assert "Content-Length:" in payload
    assert "Transfer-Encoding: chunked" in payload


def test_smuggle_te_cl_probe_shape():
    p = smuggle._te_cl_probe("target.example", "/")
    assert p.variant == "TE.CL"
    payload = p.raw_payload.decode(errors="replace")
    assert "Content-Length:" in payload
    assert "Transfer-Encoding: chunked" in payload
    # Smuggled GET must be in the body
    assert b"GET /hydra-probe-safe" in p.raw_payload


def test_smuggle_te_te_probe_uses_duplicate_te():
    p = smuggle._te_te_probe("target.example", "/")
    payload = p.raw_payload.decode(errors="replace")
    # Duplicate TE header, second one mangled
    assert payload.count("Transfer-Encoding") >= 2
    assert "xchunked" in payload


def test_smuggle_obfuscated_te_uses_tab():
    p = smuggle._obfuscated_te("target.example", "/")
    payload = p.raw_payload
    assert b"Transfer-Encoding:\tchunked" in payload


def test_smuggle_build_probes_returns_all_variants():
    probes = smuggle._build_probes("target.example", "/")
    variants = {p.variant for p in probes}
    assert variants >= {"CL.TE", "TE.CL", "TE.TE"}


# --- deception ------------------------------------------------------------

def test_deception_variants_include_static_suffixes():
    variants = deception._variants("https://example.com/")
    suffixes = {v.suffix for v in variants}
    assert ".css" in suffixes and ".js" in suffixes and ".json" in suffixes


def test_deception_variants_cover_encoded_tricks():
    variants = deception._variants("https://example.com/")
    tricks = {v.trick for v in variants}
    # Should include null-byte, semicolon, url-encoded slash tricks
    assert any(";" in t for t in tricks)
    assert any("%2f" in t for t in tricks)
    assert any("%00" in t for t in tricks)


def test_deception_looks_dynamic_true_for_json_content_type():
    assert deception._looks_dynamic(
        body='{"user":"alice"}',
        headers={"Content-Type": "application/json"},
    )


def test_deception_looks_dynamic_true_for_multiple_user_signals():
    body = 'email: alice@example.com, session=abc, first_name: alice'
    assert deception._looks_dynamic(body, {})


def test_deception_looks_dynamic_false_for_static_css():
    body = "body { color: red; padding: 5px; }"
    assert not deception._looks_dynamic(body, {"Content-Type": "text/css"})


def test_deception_cache_hint_detects_hit():
    assert deception._cache_hint({"X-Cache": "HIT from edge"}) is not None
    assert deception._cache_hint({"CF-Cache-Status": "HIT"}) is not None


def test_deception_cache_hint_detects_public_cache_control():
    assert deception._cache_hint({"Cache-Control": "public, max-age=3600"}) is not None


def test_deception_cache_hint_none_on_private():
    assert deception._cache_hint({"Cache-Control": "private, no-store"}) is None


# --- discovery ------------------------------------------------------------

def test_discovery_detects_cloudflare():
    cdns = discovery._detect_cdns(
        {"cf-ray": "abc", "Server": "cloudflare"}, "",
    )
    assert "cloudflare" in cdns


def test_discovery_detects_fastly():
    cdns = discovery._detect_cdns(
        {"X-Served-By": "cache-fastly-x1", "X-Fastly": "1"}, "",
    )
    assert "fastly" in cdns


def test_discovery_detects_vercel():
    cdns = discovery._detect_cdns(
        {"X-Vercel-Cache": "HIT", "X-Vercel-Id": "abc"}, "",
    )
    assert "vercel" in cdns


def test_discovery_is_cached_hit():
    assert discovery._is_cached({"X-Cache": "HIT"})
    assert discovery._is_cached({"Age": "42"})
    assert not discovery._is_cached({"X-Cache": "MISS"})


def test_discovery_looks_cacheable():
    assert discovery._looks_cacheable({"Cache-Control": "public, max-age=60"})
    assert not discovery._looks_cacheable({"Cache-Control": "no-store"})
    assert not discovery._looks_cacheable({"Cache-Control": "private"})


# --- downgrade ------------------------------------------------------------

def test_downgrade_probes_cover_crlf_lf_cr_variants():
    probes = downgrade._build_probes("/api/me")
    labels = {p.label for p in probes}
    assert "crlf_in_path" in labels
    assert "lf_only_in_path" in labels
    assert "cr_only_in_path" in labels


def test_downgrade_probe_pseudo_path_contains_injection():
    probes = downgrade._build_probes("/api/me")
    for p in probes:
        assert p.injected_header_name.encode() in p.pseudo_path
        assert p.injected_header_value.encode() in p.pseudo_path


# --- orchestrator + config -----------------------------------------------

def test_run_config_defaults():
    cfg = RunConfig()
    assert cfg.skip_smuggle is False
    assert cfg.skip_cache_poison is False
    assert cfg.max_endpoints == 25


def test_run_config_can_disable_modules():
    cfg = RunConfig(skip_smuggle=True, skip_downgrade=True)
    assert cfg.skip_smuggle
    assert cfg.skip_downgrade


# --- CLI ------------------------------------------------------------------

def test_hydra_cli_parser_requires_url():
    from hydra.cli import build_parser
    parser = build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args([])


def test_hydra_cli_parser_accepts_all_skip_flags():
    from hydra.cli import build_parser
    parser = build_parser()
    args = parser.parse_args([
        "--url", "https://example.com",
        "--skip-cache-poison", "--skip-param-cloak",
        "--skip-smuggle", "--skip-deception", "--skip-downgrade",
    ])
    assert args.url == "https://example.com"
    assert args.skip_smuggle
