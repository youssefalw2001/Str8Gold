"""greed orchestrator: replay each HAR request with role-aware mutations,
diff against baseline, emit findings.
"""
from __future__ import annotations

import copy
import json
import logging
from typing import Any
from urllib.parse import urlencode, urlparse, urlunparse

import aiohttp

from commonkit.diff import diff, response_signature
from commonkit.report import Finding, Report, Severity
from commonkit.wordlists import ALL_VERBS
from greed.har_parser import HarRequest
from greed.payloads import ClassifiedParam, Role, classify_dict, mutations_for

log = logging.getLogger("greed.orchestrator")

DANGEROUS_ROLES = {Role.AMOUNT, Role.DISCOUNT, Role.PRICE, Role.QUANTITY,
                     Role.USER_ID, Role.OBJECT_ID, Role.ROLE, Role.CURRENCY}


class Orchestrator:
    def __init__(self, session: aiohttp.ClientSession) -> None:
        self.session = session
        self.report = Report(tool="greed", target="")

    async def run(self, requests: list[HarRequest]) -> Report:
        if requests:
            self.report.target = requests[0].url
        stats = {"requests_replayed": 0, "params_mutated": 0, "verb_probes": 0}

        for i, req in enumerate(requests):
            log.info("[%d/%d] %s %s", i + 1, len(requests), req.method, req.url)
            baseline = await self._send(req)
            if baseline["status"] == 0:
                continue
            stats["requests_replayed"] += 1

            # Body-JSON mutations
            if req.body_type == "json" and isinstance(req.body_json, dict):
                params = classify_dict(req.body_json)
                stats["params_mutated"] += len(params)
                await self._mutate_body_json(req, baseline, params)

            # Body-form mutations
            if req.body_type == "form":
                await self._mutate_body_form(req, baseline)

            # Query-string mutations
            await self._mutate_query(req, baseline)

            # HTTP verb tampering
            await self._verb_probe(req, baseline, stats)

        self.report.stats = stats
        return self.report

    # ------------------------------------------------------------------ JSON
    async def _mutate_body_json(
        self, req: HarRequest, baseline: dict, params: list[ClassifiedParam],
    ) -> None:
        for p in params:
            for value, label in mutations_for(p):
                new_body = copy.deepcopy(req.body_json)
                _set_by_path(new_body, p.path, value)
                new_req = HarRequest(
                    method=req.method, url=req.url,
                    headers=dict(req.headers),
                    query_params=dict(req.query_params),
                    body_type="json", body_json=new_body,
                    body_raw=json.dumps(new_body),
                )
                resp = await self._send(new_req)
                self._compare(req, baseline, resp, p, label, value)

    async def _mutate_body_form(self, req: HarRequest, baseline: dict) -> None:
        for key, val in list(req.body_form.items()):
            cp = ClassifiedParam([key], _classify(key), val)
            for value, label in mutations_for(cp):
                new_form = dict(req.body_form)
                new_form[key] = _stringify(value)
                new_req = HarRequest(
                    method=req.method, url=req.url,
                    headers=dict(req.headers),
                    query_params=dict(req.query_params),
                    body_type="form", body_form=new_form,
                    body_raw=urlencode(new_form),
                )
                resp = await self._send(new_req)
                self._compare(req, baseline, resp, cp, label, value)

    async def _mutate_query(self, req: HarRequest, baseline: dict) -> None:
        for key, val in list(req.query_params.items()):
            cp = ClassifiedParam([key], _classify(key), val)
            for value, label in mutations_for(cp):
                new_query = dict(req.query_params)
                new_query[key] = _stringify(value)
                p = urlparse(req.url)
                new_url = urlunparse(p._replace(query=urlencode(new_query)))
                new_req = HarRequest(
                    method=req.method, url=new_url,
                    headers=dict(req.headers),
                    query_params=new_query,
                    body_type=req.body_type, body_raw=req.body_raw,
                    body_json=req.body_json, body_form=req.body_form,
                )
                resp = await self._send(new_req)
                self._compare(req, baseline, resp, cp, label, value)

    async def _verb_probe(
        self, req: HarRequest, baseline: dict, stats: dict,
    ) -> None:
        for verb in ALL_VERBS:
            if verb == req.method:
                continue
            new_req = HarRequest(
                method=verb, url=req.url, headers=dict(req.headers),
                query_params=dict(req.query_params),
                body_type=req.body_type, body_raw=req.body_raw,
                body_json=req.body_json, body_form=req.body_form,
            )
            resp = await self._send(new_req)
            stats["verb_probes"] += 1
            if self._is_verb_bypass(baseline, resp):
                self.report.add(Finding(
                    tool="greed", module="verb_tamper",
                    severity=Severity.HIGH,
                    target=req.url,
                    title=f"Verb bypass: {verb} succeeds where {req.method} required auth",
                    evidence={
                        "original_method": req.method,
                        "original_status": baseline["status"],
                        "candidate_method": verb,
                        "candidate_status": resp["status"],
                    },
                    reproduction=f"curl -X {verb} {req.url}",
                    remediation="Enforce auth in a middleware covering all HTTP verbs, not per-verb decorators.",
                ))

    # ----------------------------------------------------- diff + emit
    def _compare(
        self, req: HarRequest, baseline: dict, resp: dict,
        param: ClassifiedParam, label: str, mutation_value: Any,
    ) -> None:
        d = diff(baseline, resp)
        if not d.changed:
            return
        # A mutation "succeeded" if the response is still 2xx while the mutation
        # was economically absurd (negative amount, 999% discount, etc.).
        if 200 <= resp["status"] < 300 and param.role in DANGEROUS_ROLES:
            sev = _severity_for_role(param.role, label)
            self.report.add(Finding(
                tool="greed",
                module=f"param.{param.role}",
                severity=sev,
                target=req.url,
                title=f"{'.'.join(param.path)} accepts '{label}' value {mutation_value!r}",
                evidence={
                    "path": ".".join(param.path),
                    "role": param.role,
                    "mutation_label": label,
                    "mutation_value": _stringify(mutation_value),
                    "baseline_status": baseline["status"],
                    "candidate_status": resp["status"],
                    "size_delta": d.size_delta,
                },
                reproduction=self._build_repro(req, param, mutation_value),
                remediation=_remediation_for(param.role),
            ))

    def _is_verb_bypass(self, baseline: dict, resp: dict) -> bool:
        b = baseline.get("status", 0)
        c = resp.get("status", 0)
        # Success where baseline had auth-required
        return b in (401, 403) and 200 <= c < 300

    # ---------------------------------------------------- HTTP send
    async def _send(self, req: HarRequest) -> dict:
        data = None
        if req.body_type == "json":
            data = json.dumps(req.body_json).encode() if req.body_json is not None else None
        elif req.body_type == "form":
            data = urlencode(req.body_form).encode()
        elif req.body_type == "raw":
            data = req.body_raw.encode()

        # Strip content-length; aiohttp recomputes it
        headers = {k: v for k, v in req.headers.items()
                    if k.lower() not in ("content-length", "host", "cookie")}
        cookies = {}
        # Preserve Cookie header via cookies dict if present
        if "Cookie" in req.headers:
            for item in req.headers["Cookie"].split(";"):
                if "=" in item:
                    k, v = item.strip().split("=", 1)
                    cookies[k] = v

        try:
            async with self.session.request(
                req.method, req.url, headers=headers, data=data, cookies=cookies,
                allow_redirects=False,
                timeout=aiohttp.ClientTimeout(total=15),
            ) as r:
                body = await r.text(errors="replace")
                return {"status": r.status, "body": body[:16384],
                        "headers": dict(r.headers), "length": len(body)}
        except Exception as e:
            return {"status": 0, "body": f"err:{e}", "headers": {}, "length": 0}

    def _build_repro(
        self, req: HarRequest, param: ClassifiedParam, mutation_value: Any,
    ) -> str:
        return (
            f"# {req.method} {req.url}\n"
            f"# mutated {'.'.join(param.path)} = {mutation_value!r}\n"
            f"# role={param.role}"
        )


def _classify(name: str) -> str:
    from greed.payloads import _PATTERNS
    for role, pat in _PATTERNS:
        if pat.search(name):
            return role
    return Role.UNKNOWN


def _set_by_path(root: Any, path: list[str], value: Any) -> None:
    ref = root
    for p in path[:-1]:
        if isinstance(ref, list):
            ref = ref[int(p)]
        else:
            ref = ref[p]
    last = path[-1]
    if isinstance(ref, list):
        ref[int(last)] = value
    else:
        ref[last] = value


def _stringify(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, (dict, list)):
        return json.dumps(v)
    return str(v)


def _severity_for_role(role: str, label: str) -> Severity:
    if role in (Role.AMOUNT, Role.PRICE, Role.DISCOUNT):
        if any(k in label for k in ("negative", "over_100", "extreme", "int64_min", "sub_cent")):
            return Severity.CRITICAL
        return Severity.HIGH
    if role == Role.ROLE:
        return Severity.CRITICAL
    if role in (Role.USER_ID, Role.OBJECT_ID):
        return Severity.HIGH
    return Severity.MEDIUM


def _remediation_for(role: str) -> str:
    m = {
        Role.AMOUNT: "Validate amount server-side: must be > 0, within a reasonable ceiling, denominated in the expected currency. Never trust client-supplied amount.",
        Role.DISCOUNT: "Cap discount at 100%. Reject negative discounts.",
        Role.PRICE: "Never accept a client-supplied price for a known product; look it up from the catalog.",
        Role.QUANTITY: "Validate quantity is a positive integer within a per-user/per-order ceiling.",
        Role.USER_ID: "Authorization must be tied to the authenticated session, not to client-supplied user IDs.",
        Role.OBJECT_ID: "Verify the authenticated user owns the referenced object before returning or mutating it (BOLA fix).",
        Role.ROLE: "Never trust a client-supplied role. Roles come from the session/identity store.",
        Role.CURRENCY: "Accept only the small set of currencies your service supports; reject unknowns.",
    }
    return m.get(role, "Validate input server-side against a strict schema.")
