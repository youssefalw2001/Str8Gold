"""Orchestrator: runs every mutation against every auth-gated endpoint,
diffs responses against baselines, produces findings.
"""
from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from typing import Any

import aiohttp

from commonkit.diff import response_signature
from commonkit.jwt_util import decode_jwt
from commonkit.report import Finding, Report, Severity
from wraith.baseline import EndpointBaseline, capture, is_auth_gated, _snap
from wraith.discovery import discover
from wraith.mutations import TokenVariant
from wraith.mutations import jwt_header, jwt_claims, jwt_signature, headers, session as session_mut

log = logging.getLogger("wraith.orchestrator")


@dataclass
class Config:
    target_url: str
    valid_token: str
    auth_header: str = "Authorization"
    attacker_jwks_url: str | None = None
    server_public_key: bytes | None = None
    extra_secrets: list[str] = field(default_factory=list)
    concurrency: int = 12
    crawl: bool = True


class Orchestrator:
    def __init__(self, session: aiohttp.ClientSession, config: Config) -> None:
        self.session = session
        self.config = config
        self.report = Report(tool="wraith", target=config.target_url)

    async def run(self) -> Report:
        # 1. Discover endpoints
        log.info("discovering endpoints from %s", self.config.target_url)
        endpoints = await discover(self.session, self.config.target_url,
                                     crawl=self.config.crawl)
        log.info("found %d candidate endpoints", len(endpoints))

        # 2. Baseline capture
        log.info("capturing baselines")
        baselines = await capture(
            self.session, endpoints, self.config.valid_token,
            self.config.auth_header,
        )

        auth_gated = [b for b in baselines.values() if is_auth_gated(b)]
        log.info("auth-gated endpoints: %d / %d",
                 len(auth_gated), len(baselines))
        self.report.stats["endpoints_total"] = len(endpoints)
        self.report.stats["endpoints_auth_gated"] = len(auth_gated)

        # 3. Cookie / Set-Cookie audit from baseline responses
        self._audit_cookies(baselines)

        # 4. Build mutation set
        variants = self._build_variants()
        log.info("built %d mutation variants", len(variants))
        self.report.stats["mutations"] = len(variants)

        # 5. Run mutations against each auth-gated endpoint
        sem = asyncio.Semaphore(self.config.concurrency)
        tasks = []
        for baseline in auth_gated:
            for variant in variants:
                tasks.append(self._probe(sem, baseline, variant))
        results = await asyncio.gather(*tasks, return_exceptions=True)
        self.report.stats["probes_run"] = len(tasks)
        self.report.stats["errors"] = sum(1 for r in results if isinstance(r, Exception))

        return self.report

    def _build_variants(self) -> list[TokenVariant]:
        variants: list[TokenVariant] = []
        # JWT-family variants (only if the token parses as a JWT)
        try:
            jwt = decode_jwt(self.config.valid_token)
            variants.extend(jwt_header.build(
                jwt,
                public_key=self.config.server_public_key,
                attacker_jwks=self.config.attacker_jwks_url,
            ))
            variants.extend(jwt_claims.build(jwt))
            variants.extend(jwt_signature.build(jwt, self.config.extra_secrets))
        except Exception as e:
            log.debug("token is not a JWT (%s) — skipping JWT mutations", e)

        # Header-layer variants (do not depend on JWT structure)
        variants.extend(headers.build_ip_spoof())
        variants.extend(headers.build_url_override(["/admin", "/api/admin",
                                                     "/administrator"]))
        variants.extend(headers.build_verb_tamper([""]))
        variants.extend(headers.build_auth_header_bypass(self.config.valid_token))
        return variants

    def _audit_cookies(self, baselines: dict[str, EndpointBaseline]) -> None:
        seen: set[str] = set()
        for b in baselines.values():
            for header_name, header_val in b.auth_valid.get("headers", {}).items():
                if header_name.lower() != "set-cookie":
                    continue
                # aiohttp folds multiple Set-Cookie headers into one string
                for one in header_val.split(","):
                    insp = session_mut.parse_set_cookie(one)
                    if not insp or insp.name in seen:
                        continue
                    seen.add(insp.name)
                    for finding in session_mut.audit_cookie(insp):
                        self.report.add(finding)

    async def _probe(
        self, sem: asyncio.Semaphore,
        baseline: EndpointBaseline, variant: TokenVariant,
    ) -> None:
        async with sem:
            # Assemble the mutated request
            method = variant.method_override or "GET"
            url = _apply_path_override(baseline.url, variant.path_override)
            hdrs: dict[str, str] = dict(variant.headers)
            if variant.token:
                hdrs[self.config.auth_header] = _format_auth(
                    variant.token, self.config.auth_header,
                )
            # Never send the original valid token if variant supplies one
            body = variant.body_override
            snap = await _snap(self.session, url, method=method,
                                headers=hdrs, body=body)

            if self._is_success(baseline, snap):
                self._emit_finding(baseline, variant, snap)

    def _is_success(
        self, baseline: EndpointBaseline, snap: dict[str, Any]
    ) -> bool:
        """The mutation is a bypass if the response looks like the AUTH baseline
        rather than the UNAUTH or INVALID-AUTH baselines."""
        unauth_sig = response_signature(
            baseline.unauth.get("status", 0), baseline.unauth.get("body", ""),
            baseline.unauth.get("headers", {}),
        )
        invalid_sig = response_signature(
            baseline.auth_invalid.get("status", 0),
            baseline.auth_invalid.get("body", ""),
            baseline.auth_invalid.get("headers", {}),
        )
        valid_sig = response_signature(
            baseline.auth_valid.get("status", 0),
            baseline.auth_valid.get("body", ""),
            baseline.auth_valid.get("headers", {}),
        )
        candidate_sig = response_signature(
            snap.get("status", 0), snap.get("body", ""),
            snap.get("headers", {}),
        )
        # Candidate matches valid baseline AND differs from unauth/invalid
        if candidate_sig == valid_sig and candidate_sig != unauth_sig \
                and candidate_sig != invalid_sig:
            return True
        # Fallback heuristic: 2xx status with body length within 20% of valid
        cand_st = snap.get("status", 0)
        valid_st = baseline.auth_valid.get("status", 0)
        if 200 <= cand_st < 300 and 200 <= valid_st < 300:
            cand_len = snap.get("length", 0)
            valid_len = baseline.auth_valid.get("length", 1)
            if valid_len > 0 and abs(cand_len - valid_len) / valid_len < 0.2:
                # Only if the unauth baseline was clearly different
                unauth_st = baseline.unauth.get("status", 0)
                if unauth_st in (401, 403, 302, 0) or unauth_st != cand_st:
                    return True
        return False

    def _emit_finding(
        self, baseline: EndpointBaseline, variant: TokenVariant,
        snap: dict[str, Any],
    ) -> None:
        sev_map = {
            "CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH,
            "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW,
        }
        sev = sev_map.get(variant.severity_hint, Severity.MEDIUM)
        repro = _build_repro(baseline.url, variant, self.config.auth_header)
        self.report.add(Finding(
            tool="wraith",
            module=variant.module,
            severity=sev,
            target=baseline.url,
            title=f"Auth bypass via {variant.name}",
            evidence={
                "unauth_status": baseline.unauth.get("status"),
                "valid_status": baseline.auth_valid.get("status"),
                "candidate_status": snap.get("status"),
                "candidate_length": snap.get("length"),
                "variant_description": variant.description,
            },
            reproduction=repro,
            remediation=variant.remediation,
        ))


def _apply_path_override(url: str, override: str | None) -> str:
    if not override:
        return url
    from urllib.parse import urlparse, urlunparse
    p = urlparse(url)
    return urlunparse(p._replace(path=override, query=""))


def _format_auth(token: str, header_name: str) -> str:
    if header_name.lower() == "authorization":
        return f"Bearer {token}"
    return token


def _build_repro(url: str, variant: TokenVariant, auth_header: str) -> str:
    method = variant.method_override or "GET"
    lines = [f"curl -k -X {method} '{url}' \\"]
    if variant.token:
        lines.append(f"  -H '{auth_header}: Bearer {variant.token[:80]}...' \\")
    for k, v in variant.headers.items():
        lines.append(f"  -H '{k}: {v}' \\")
    lines[-1] = lines[-1].rstrip(" \\")
    return "\n".join(lines)
