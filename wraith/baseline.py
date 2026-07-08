"""Baseline capture for endpoint diff-comparison.

For each endpoint, capture three states:
  - unauth: no token
  - auth_valid: user's known-good token
  - auth_invalid: a random-garbage token (some servers 401 on any invalid)

Later mutations are diffed against the three anchors. If a mutation
response looks more like `auth_valid` than `unauth` or `auth_invalid`,
the mutation likely granted access.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any

import aiohttp


@dataclass
class EndpointBaseline:
    url: str
    unauth: dict[str, Any] = field(default_factory=dict)
    auth_valid: dict[str, Any] = field(default_factory=dict)
    auth_invalid: dict[str, Any] = field(default_factory=dict)


async def _snap(
    session: aiohttp.ClientSession, url: str,
    method: str = "GET", headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> dict[str, Any]:
    try:
        async with session.request(
            method, url, headers=headers or {}, data=body,
            allow_redirects=False,
        ) as r:
            text = await r.text(errors="replace")
            return {
                "status": r.status,
                "body": text[:32768],
                "headers": dict(r.headers),
                "length": len(text),
            }
    except Exception as e:
        return {"status": 0, "body": f"err:{e}", "headers": {}, "length": 0}


async def capture(
    session: aiohttp.ClientSession, urls: list[str],
    valid_token: str, auth_header: str = "Authorization",
) -> dict[str, EndpointBaseline]:
    baselines: dict[str, EndpointBaseline] = {}
    sem = asyncio.Semaphore(12)
    garbage_token = "wraith.garbage.token." + "A" * 64

    async def _one(url: str) -> None:
        async with sem:
            unauth_r = await _snap(session, url)
            auth_r = await _snap(session, url, headers={
                auth_header: _format_token(valid_token, auth_header)
            })
            invalid_r = await _snap(session, url, headers={
                auth_header: _format_token(garbage_token, auth_header)
            })
            baselines[url] = EndpointBaseline(
                url=url, unauth=unauth_r,
                auth_valid=auth_r, auth_invalid=invalid_r,
            )

    await asyncio.gather(*[_one(u) for u in urls])
    return baselines


def _format_token(token: str, header_name: str) -> str:
    lname = header_name.lower()
    if lname == "authorization":
        return f"Bearer {token}"
    if lname == "cookie":
        return token
    return token


def is_auth_gated(baseline: EndpointBaseline) -> bool:
    """Heuristic: an endpoint is 'auth-gated' if its unauth response differs
    meaningfully from its auth response."""
    if baseline.unauth.get("status") == 0 or baseline.auth_valid.get("status") == 0:
        return False
    unauth_st = baseline.unauth.get("status")
    auth_st = baseline.auth_valid.get("status")
    # Common patterns: 401/403/302 -> 200, or big size delta
    if unauth_st in (401, 403) and auth_st == 200:
        return True
    if unauth_st == 302 and auth_st == 200:
        return True
    size_delta = abs(baseline.auth_valid.get("length", 0) -
                     baseline.unauth.get("length", 0))
    if size_delta > 500:
        return True
    return False
