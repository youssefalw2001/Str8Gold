"""HTTP/2 -> HTTP/1.1 downgrade smuggling.

Backend infrastructure often reverse-proxies HTTP/2 to HTTP/1.1. If the
proxy converts H2 headers naively without normalizing CR/LF bytes in
pseudo-header / header values, the emitted H1 request contains injected
newlines that split into two requests on the backend.

Detection method:

  Open an H2 connection to the target. Send a request whose :path
  pseudo-header contains raw CRLF followed by a fake second request:

    :path = /hydra-h2-probe\r\nX-Injected: 1\r\nGarbage: X

  If the target's H2 -> H1 downgrader emits:

    GET /hydra-h2-probe HTTP/1.1
    X-Injected: 1
    Garbage: X
    Host: ...

  the backend now sees an X-Injected header we never legitimately sent.
  If that header shows up echoed in the response body OR in a response
  header, the downgrade is broken.

We use the `h2` library that already ships as a deadlock dependency.
Every probe hits ONLY the target URL — no cross-origin, no lateral
smuggling into other hosts' requests.
"""
from __future__ import annotations

import asyncio
import logging
import socket
import ssl
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from commonkit.report import Finding, Severity

log = logging.getLogger("hydra.downgrade")

try:
    import h2.connection
    import h2.config
    import h2.events
    _H2_AVAILABLE = True
except ImportError:
    _H2_AVAILABLE = False


@dataclass
class DowngradeProbe:
    label: str
    pseudo_path: bytes
    injected_header_name: str
    injected_header_value: str
    description: str


def _build_probes(base_path: str) -> list[DowngradeProbe]:
    marker = "HydraDowngradeMarker42"
    return [
        DowngradeProbe(
            label="crlf_in_path",
            pseudo_path=(f"{base_path}\r\nX-Hydra-Injected: {marker}").encode(),
            injected_header_name="X-Hydra-Injected",
            injected_header_value=marker,
            description=(
                "Raw CR/LF injected into H2 :path pseudo-header. A downgrader "
                "that concatenates without normalization emits it as an H1 "
                "header."
            ),
        ),
        DowngradeProbe(
            label="lf_only_in_path",
            pseudo_path=(f"{base_path}\nX-Hydra-Injected: {marker}").encode(),
            injected_header_name="X-Hydra-Injected",
            injected_header_value=marker,
            description=(
                "Bare LF (no CR) injected — some downgraders only strip \\r\\n "
                "as a pair and pass \\n unchanged."
            ),
        ),
        DowngradeProbe(
            label="cr_only_in_path",
            pseudo_path=(f"{base_path}\rX-Hydra-Injected: {marker}").encode(),
            injected_header_name="X-Hydra-Injected",
            injected_header_value=marker,
            description=(
                "Bare CR injected — variant of LF-only smuggling for parsers "
                "that split on either character."
            ),
        ),
    ]


async def _h2_send_one(
    host: str, port: int, use_tls: bool, method: bytes,
    authority: bytes, pseudo_path: bytes,
    timeout: float = 12.0,
) -> tuple[int, str, dict[str, str]] | None:
    """Send a single H2 request and return response (status, body, headers).

    Uses a raw socket + the `h2` library because aiohttp normalizes
    headers before sending, which strips the CRLF we intentionally
    inject.
    """
    loop = asyncio.get_event_loop()

    def _do() -> tuple[int, str, dict[str, str]] | None:
        raw = socket.create_connection((host, port), timeout=timeout)
        try:
            if use_tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                ctx.set_alpn_protocols(["h2"])
                sock = ctx.wrap_socket(raw, server_hostname=host)
                if sock.selected_alpn_protocol() != "h2":
                    log.debug("target does not speak HTTP/2 via ALPN")
                    sock.close()
                    return None
            else:
                sock = raw
            conn = h2.connection.H2Connection(
                config=h2.config.H2Configuration(client_side=True)
            )
            conn.initiate_connection()
            sock.sendall(conn.data_to_send())

            headers = [
                (b":method", method),
                (b":authority", authority),
                (b":scheme", b"https" if use_tls else b"http"),
                (b":path", pseudo_path),
                (b"user-agent", b"hydra-audit/1.0"),
                (b"accept", b"*/*"),
            ]
            stream_id = conn.get_next_available_stream_id()
            try:
                conn.send_headers(stream_id, headers, end_stream=True,
                                    validate_outbound=False)
            except TypeError:
                # older h2 without validate_outbound
                conn.send_headers(stream_id, headers, end_stream=True)
            sock.sendall(conn.data_to_send())

            body_parts: list[bytes] = []
            resp_headers: dict[str, str] = {}
            status = 0
            deadline = time.time() + timeout
            while time.time() < deadline:
                try:
                    sock.settimeout(max(0.5, deadline - time.time()))
                    data = sock.recv(65535)
                except socket.timeout:
                    break
                if not data:
                    break
                events = conn.receive_data(data)
                done = False
                for event in events:
                    if isinstance(event, h2.events.ResponseReceived):
                        for k, v in event.headers:
                            k_s = k.decode("iso-8859-1", errors="replace")
                            v_s = v.decode("iso-8859-1", errors="replace")
                            if k_s == ":status":
                                try:
                                    status = int(v_s)
                                except ValueError:
                                    status = 0
                            else:
                                resp_headers[k_s] = v_s
                    elif isinstance(event, h2.events.DataReceived):
                        body_parts.append(event.data)
                        conn.acknowledge_received_data(
                            event.flow_controlled_length, event.stream_id
                        )
                    elif isinstance(event, h2.events.StreamEnded):
                        done = True
                sock.sendall(conn.data_to_send())
                if done:
                    break
            body = b"".join(body_parts).decode("utf-8", errors="replace")
            return status, body, resp_headers
        except Exception as e:
            log.debug("h2 send failed: %s", e)
            return None
        finally:
            try:
                raw.close()
            except Exception:
                pass

    try:
        return await loop.run_in_executor(None, _do)
    except Exception as e:
        log.debug("downgrade probe execution error: %s", e)
        return None


async def probe_url(url: str) -> list[Finding]:
    if not _H2_AVAILABLE:
        return [Finding(
            tool="hydra", module="downgrade",
            severity=Severity.INFO, target=url,
            title="HTTP/2 downgrade probe skipped: 'h2' library not installed",
            evidence={"reason": "python -m pip install 'h2>=4.1'"},
            remediation="Install the h2 dependency to enable H2 downgrade tests.",
        )]

    parsed = urlparse(url)
    host = parsed.hostname or ""
    if not host:
        return []
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    use_tls = parsed.scheme == "https"
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    findings: list[Finding] = []

    # First establish H2 is actually spoken. If not, exit clean.
    baseline = await _h2_send_one(
        host, port, use_tls, b"GET", host.encode(), path.encode(),
    )
    if baseline is None:
        findings.append(Finding(
            tool="hydra", module="downgrade",
            severity=Severity.INFO, target=url,
            title="Target did not negotiate HTTP/2 via ALPN — downgrade tests inapplicable",
            evidence={"host": host, "port": port},
        ))
        return findings

    probes = _build_probes(path)
    for p in probes:
        result = await _h2_send_one(
            host, port, use_tls, b"GET", host.encode(), p.pseudo_path,
        )
        if result is None:
            continue
        status, body, resp_headers = result

        reflected_in_body = p.injected_header_value in body
        reflected_in_headers = any(
            p.injected_header_value in v for v in resp_headers.values()
        )
        echoed_header = p.injected_header_name.lower() in {
            k.lower() for k in resp_headers.keys()
        }

        if reflected_in_body or reflected_in_headers or echoed_header:
            findings.append(Finding(
                tool="hydra", module="downgrade",
                severity=Severity.CRITICAL, target=url,
                title=(
                    f"HTTP/2 -> HTTP/1.1 downgrade smuggling: '{p.label}' "
                    f"injected header reflected in response"
                ),
                evidence={
                    "probe": p.label,
                    "description": p.description,
                    "pseudo_path_hex": p.pseudo_path.hex(),
                    "injected_header": p.injected_header_name,
                    "injected_value": p.injected_header_value,
                    "reflected_in_body": reflected_in_body,
                    "reflected_in_headers": reflected_in_headers,
                    "response_echoed_header": echoed_header,
                    "status": status,
                    "response_headers_sample": dict(list(resp_headers.items())[:12]),
                    "body_prefix": body[:400],
                },
                remediation=(
                    "The H2->H1 downgrader is not normalizing CR/LF in header "
                    "values. Fix at the proxy: reject requests where any "
                    "pseudo-header or regular header contains 0x0A or 0x0D. "
                    "H2 spec (RFC 7540 §10.3) requires this validation."
                ),
            ))
    return findings
