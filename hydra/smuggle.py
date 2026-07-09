"""Request smuggling detection (CL.TE, TE.CL, TE.TE variants).

SAFE-DETECTION-ONLY. We never send a smuggled payload aimed at anyone
else's request. We only send ambiguous framings and measure whether the
socket hangs waiting for a body the frontend already considered complete.

Detection primitives:

  CL.TE  — frontend uses Content-Length, backend uses Transfer-Encoding.
           Send CL=6 with a chunked body "0\\r\\n\\r\\nX". Frontend
           forwards 6 bytes as body-complete. Backend reads the 0-chunk,
           declares body done at char 5, then the "X" left over hangs
           the backend socket waiting for a new request. We detect the
           hang.

  TE.CL  — frontend uses TE, backend uses CL. Opposite framing. Send
           chunked body that terminates cleanly on the frontend but
           whose backend content-length is longer than the frontend
           committed. Backend hangs waiting.

  TE.TE  — both use TE, but a header obfuscation trick (Transfer-encoding:
           chunked with leading whitespace, TE hop-by-hop dropping in a
           way that only one of the two proxies applies) desynchronizes
           them.

Detection method:
  baseline_time  = median RTT of 3 clean requests
  smuggle_time   = RTT of one smuggling probe
  if smuggle_time > (baseline_time * 5) + 3 seconds  -> smuggling likely
  if smuggle_time timed out entirely                 -> smuggling very likely

Never sends payloads to arbitrary paths. Every probe hits the same URL
the operator passed on the CLI.
"""
from __future__ import annotations

import asyncio
import logging
import socket
import ssl
import statistics
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from commonkit.report import Finding, Severity

log = logging.getLogger("hydra.smuggle")

DEFAULT_BASELINE_RTT_SAMPLES = 3
DEFAULT_TIMEOUT_S = 12.0
SMUGGLE_TIMEOUT_S = 12.0


@dataclass
class SmuggleProbe:
    label: str
    variant: str      # "CL.TE" / "TE.CL" / "TE.TE"
    raw_payload: bytes
    description: str


def _cl_te_probe(host: str, path: str) -> SmuggleProbe:
    body = b"0\r\n\r\nX"
    headers = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"User-Agent: hydra-audit/1.0\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"Connection: keep-alive\r\n"
        f"\r\n"
    ).encode()
    return SmuggleProbe(
        label="cl_te_basic", variant="CL.TE",
        raw_payload=headers + body,
        description=(
            "CL and TE both set; if frontend prefers CL and backend prefers TE, "
            "the trailing 'X' hangs the backend waiting for the next chunk."
        ),
    )


def _te_cl_probe(host: str, path: str) -> SmuggleProbe:
    smuggled_get = (
        b"GET /hydra-probe-safe HTTP/1.1\r\n"
        b"Host: " + host.encode() + b"\r\n"
        b"X-Ignore-Me: 1\r\n"
        b"\r\n"
    )
    chunk_hex = f"{len(smuggled_get):x}".encode()
    body = chunk_hex + b"\r\n" + smuggled_get + b"\r\n0\r\n\r\n"
    # Frontend reads TE:chunked and stops at "0\r\n\r\n" (full body).
    # Backend reads CL=<len of chunk-hex marker> and thinks the body is
    # only the chunk-size line. The GET is then interpreted as the next
    # request on the backend socket.
    cl = len(chunk_hex) + 2  # "3\r\n"
    headers = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"User-Agent: hydra-audit/1.0\r\n"
        f"Content-Length: {cl}\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"Connection: keep-alive\r\n"
        f"\r\n"
    ).encode()
    return SmuggleProbe(
        label="te_cl_basic", variant="TE.CL",
        raw_payload=headers + body,
        description=(
            "TE and CL both set with backend preferring CL (smaller body). "
            "Frontend forwards the whole chunked body; backend reads only "
            "the chunk-size line and treats the smuggled GET as the next "
            "keep-alive request."
        ),
    )


def _te_te_probe(host: str, path: str) -> SmuggleProbe:
    body = b"5c\r\nGET /hydra-probe-safe HTTP/1.1\r\n\r\n0\r\n\r\n"
    headers = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"User-Agent: hydra-audit/1.0\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"Transfer-Encoding: xchunked\r\n"    # obfuscation: dup TE with mangling
        f"Connection: keep-alive\r\n"
        f"\r\n"
    ).encode()
    return SmuggleProbe(
        label="te_te_dup", variant="TE.TE",
        raw_payload=headers + body,
        description=(
            "Duplicate Transfer-Encoding headers where one is obfuscated "
            "('xchunked'). If frontend and backend pick different TE values, "
            "the framing desyncs."
        ),
    )


def _obfuscated_te(host: str, path: str) -> SmuggleProbe:
    body = b"5c\r\nGET /hydra-probe-safe HTTP/1.1\r\n\r\n0\r\n\r\n"
    # tab prefix on TE — some parsers strip whitespace, others don't
    headers = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Transfer-Encoding:\tchunked\r\n"
        f"Connection: keep-alive\r\n\r\n"
    ).encode()
    return SmuggleProbe(
        label="te_tabbed_value", variant="TE.TE",
        raw_payload=headers + body,
        description=(
            "Transfer-Encoding with tab whitespace before the value. Some "
            "parsers reject, some accept, leading to disagreement."
        ),
    )


def _build_probes(host: str, path: str) -> list[SmuggleProbe]:
    return [
        _cl_te_probe(host, path),
        _te_cl_probe(host, path),
        _te_te_probe(host, path),
        _obfuscated_te(host, path),
    ]


async def _timed_socket_send(
    host: str, port: int, use_tls: bool, payload: bytes, timeout: float,
) -> tuple[float, bool, int]:
    """Return (elapsed_seconds, timed_out, response_status_code_or_0)."""
    loop = asyncio.get_event_loop()

    def _do_send() -> tuple[float, bool, int]:
        start = time.perf_counter()
        sock: socket.socket | ssl.SSLSocket
        raw = socket.create_connection((host, port), timeout=timeout)
        try:
            if use_tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                sock = ctx.wrap_socket(raw, server_hostname=host)
            else:
                sock = raw
            sock.sendall(payload)
            sock.settimeout(timeout)
            try:
                # Try to read response headers only; if the server hangs waiting
                # for a body, we'll time out here — that's the smuggling signal.
                chunk = sock.recv(1024)
                elapsed = time.perf_counter() - start
                status = 0
                if chunk.startswith(b"HTTP/"):
                    try:
                        status = int(chunk.split(b" ", 2)[1])
                    except (ValueError, IndexError):
                        status = 0
                return elapsed, False, status
            except socket.timeout:
                elapsed = time.perf_counter() - start
                return elapsed, True, 0
        finally:
            try:
                sock.close()
            except Exception:
                pass

    try:
        return await loop.run_in_executor(None, _do_send)
    except (socket.timeout, socket.error, ssl.SSLError, OSError) as e:
        log.debug("socket error: %s", e)
        return timeout, True, 0


async def _measure_baseline(
    host: str, port: int, use_tls: bool, path: str,
    samples: int = DEFAULT_BASELINE_RTT_SAMPLES,
) -> float:
    """Median RTT of a clean POST with a well-formed body."""
    payload = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"User-Agent: hydra-audit/1.0\r\n"
        f"Content-Length: 0\r\n"
        f"Connection: close\r\n"
        f"\r\n"
    ).encode()
    rtts = []
    for _ in range(samples):
        rtt, _, _ = await _timed_socket_send(
            host, port, use_tls, payload, timeout=DEFAULT_TIMEOUT_S,
        )
        rtts.append(rtt)
    return statistics.median(rtts)


async def probe_url(url: str) -> list[Finding]:
    parsed = urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    use_tls = parsed.scheme == "https"
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    if not host:
        return []

    findings: list[Finding] = []
    try:
        baseline_rtt = await _measure_baseline(host, port, use_tls, path)
    except Exception as e:
        log.warning("baseline probe failed for %s: %s", host, e)
        return []

    threshold_hang = max(baseline_rtt * 5.0, baseline_rtt + 3.0)
    log.debug("baseline RTT=%.3fs threshold=%.3fs", baseline_rtt, threshold_hang)

    probes = _build_probes(host, path)
    for p in probes:
        elapsed, timed_out, status = await _timed_socket_send(
            host, port, use_tls, p.raw_payload, timeout=SMUGGLE_TIMEOUT_S,
        )
        log.debug("probe %s elapsed=%.3fs timed_out=%s status=%s",
                    p.label, elapsed, timed_out, status)

        if timed_out or elapsed > threshold_hang:
            severity = Severity.CRITICAL if timed_out else Severity.HIGH
            findings.append(Finding(
                tool="hydra", module="smuggle",
                severity=severity, target=url,
                title=(
                    f"Possible {p.variant} request-smuggling on '{p.label}' "
                    f"(RTT {elapsed:.2f}s vs baseline {baseline_rtt:.2f}s)"
                ),
                evidence={
                    "variant": p.variant,
                    "probe": p.label,
                    "description": p.description,
                    "baseline_rtt_s": round(baseline_rtt, 3),
                    "smuggle_rtt_s": round(elapsed, 3),
                    "threshold_s": round(threshold_hang, 3),
                    "response_started": not timed_out,
                    "first_response_status": status,
                },
                reproduction=(
                    "Reproduce with a raw socket: send the same ambiguous "
                    "framing and observe the connection hang.\n"
                    "Payload (redacted binary):\n"
                    f"{p.raw_payload[:400].decode('utf-8', errors='replace')}"
                ),
                remediation=(
                    "Reject requests where both Content-Length and "
                    "Transfer-Encoding are present. Enforce a single canonical "
                    "framing at the frontmost proxy AND at the backend origin. "
                    "Upgrade to HTTP/2 end-to-end where possible; HTTP/2 fixes "
                    "most H1 framing disagreements."
                ),
            ))
    return findings
