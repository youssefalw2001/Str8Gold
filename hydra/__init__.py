"""hydra - HTTP cache poisoning, request smuggling, and desync framework.

Six distinct attack surfaces, one orchestrator:

  1. Unkeyed header cache poisoning
     Probes the standard James-Kettle catalog of hop-by-hop / infrastructure
     headers (X-Forwarded-Host, X-Original-URL, Forwarded, etc.) that
     shouldn't influence cached responses but sometimes do. Reflection
     into body or reflected-in-headers with a cache-hit confirmation
     escalates to CRITICAL.

  2. Parameter cloaking / HTTP parameter pollution
     Duplicate query parameters, null-byte / semicolon / tab / unicode
     splitting, [] array notation. Detects frontend/backend parser
     disagreement.

  3. Request smuggling (CL.TE, TE.CL, TE.TE)
     Non-destructive timing-side-channel detection: send an ambiguous
     framing and measure whether the socket hangs waiting for a body
     the frontend already committed as complete. Never sends smuggled
     payloads to arbitrary paths.

  4. HTTP/2 downgrade smuggling
     H2 request with CR/LF in a pseudo-header value. If the backend
     downgrades to H1 without normalizing, the CRLF splits the request.
     Detection uses body reflection only; no state changes attempted.

  5. Web cache deception
     /account/settings/foo.css style probes. If the authenticated
     endpoint returns user data AND the response is cacheable via the
     appended static-looking suffix, sensitive data leaks to the next
     cache-miss visitor.

  6. Cacheable endpoint discovery
     Shallow same-origin crawl + cache-header analysis (X-Cache,
     CF-Cache-Status, Age, Vary, Cache-Control) to identify what's
     worth probing.

Everything is read-only. Cache-buster query parameters (?_cb=<rand>) are
used on every write so no real cache entry is corrupted during audit.
"""
from __future__ import annotations

__version__ = "1.0.0"
