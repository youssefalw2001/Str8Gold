"""HTTP/2 single-packet burst + HTTP/1.1 pipelined fallback.

Single-packet approach (H2):
  1. Open TLS + complete H2 preface
  2. For each of N requests, generate HEADERS + DATA[:-1] frames with
     END_STREAM=False, leaving the last body byte off
  3. Write ALL of those frames in ONE socket.send()
  4. For each request, prepare its LAST body byte as a DATA frame with
     END_STREAM=True. Write all last-byte frames in a second send()

Result: N requests are received by the server essentially simultaneously
because the last bytes arrive together, forcing HTTP parsing/dispatch
to hit within microseconds of each other.

If HTTP/2 is unavailable (no h2 dep, target refuses H2), fall back to
N concurrent HTTP/1.1 connections opened in parallel. Weaker but still
useful for race testing.
"""
from __future__ import annotations

import asyncio
import ssl
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

try:
    import h2.config
    import h2.connection
    import h2.events
    _H2_OK = True
except ImportError:
    _H2_OK = False


@dataclass
class RaceResponse:
    stream_id: int
    status: int
    body: bytes = b""
    headers: dict[str, str] = field(default_factory=dict)
    elapsed_ms: float = 0.0
    error: str = ""


@dataclass
class RaceRequest:
    method: str = "GET"
    path: str = "/"
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""


async def single_packet_h2(
    target_url: str,
    requests: list[RaceRequest],
    *,
    verify_tls: bool = False,
    connect_timeout: float = 10.0,
    read_timeout: float = 15.0,
) -> list[RaceResponse]:
    if not _H2_OK:
        raise RuntimeError("h2 library not installed; install 'h2' or use fallback")

    parsed = urlparse(target_url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    use_tls = parsed.scheme == "https"

    # Open TCP
    if use_tls:
        ctx = ssl.create_default_context()
        ctx.set_alpn_protocols(["h2"])
        if not verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ctx, server_hostname=host),
            timeout=connect_timeout,
        )
        alpn = writer.get_extra_info("ssl_object").selected_alpn_protocol()
        if alpn != "h2":
            writer.close()
            await writer.wait_closed()
            raise RuntimeError(f"server selected ALPN={alpn!r}, not h2")
    else:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=connect_timeout,
        )

    conn = h2.connection.H2Connection(
        config=h2.config.H2Configuration(client_side=True, header_encoding="utf-8")
    )
    conn.initiate_connection()
    writer.write(conn.data_to_send())
    await writer.drain()

    # Send SETTINGS ack
    data = await asyncio.wait_for(reader.read(65535), timeout=read_timeout)
    conn.receive_data(data)

    # Prepare N streams
    stream_ids: list[int] = []
    first_burst = bytearray()
    last_bytes: list[tuple[int, bytes]] = []

    for i, req in enumerate(requests):
        sid = conn.get_next_available_stream_id()
        stream_ids.append(sid)
        hdrs = [
            (":method", req.method),
            (":scheme", parsed.scheme),
            (":authority", host + (f":{port}" if port not in (80, 443) else "")),
            (":path", req.path),
        ]
        for k, v in req.headers.items():
            if k.lower() in (":method", ":scheme", ":authority", ":path",
                              "host", "connection", "transfer-encoding",
                              "upgrade", "keep-alive"):
                continue
            hdrs.append((k.lower(), v))
        if req.body:
            hdrs.append(("content-length", str(len(req.body))))
        conn.send_headers(sid, hdrs, end_stream=(not req.body))
        if req.body and len(req.body) > 1:
            # Send body[:-1] now with END_STREAM=False
            conn.send_data(sid, req.body[:-1], end_stream=False)
            last_bytes.append((sid, req.body[-1:]))
        elif req.body:
            # 1-byte body — still send with END_STREAM=False, then send it as last
            last_bytes.append((sid, req.body))
        # For no-body: END_STREAM was already set in send_headers
        first_burst += conn.data_to_send()

    # Single-packet write #1: everything except last bytes
    writer.write(bytes(first_burst))
    await writer.drain()

    # Prepare last-byte burst
    last_burst = bytearray()
    for sid, byte in last_bytes:
        conn.send_data(sid, byte, end_stream=True)
    for sid, req in zip(stream_ids, requests):
        if not req.body:
            continue  # end_stream already set on HEADERS
    last_burst += conn.data_to_send()

    # Single-packet write #2: all last bytes together (this is the "single packet" moment)
    t0 = time.perf_counter()
    writer.write(bytes(last_burst))
    await writer.drain()

    # Read responses
    responses: dict[int, RaceResponse] = {
        sid: RaceResponse(stream_id=sid, status=0) for sid in stream_ids
    }
    done: set[int] = set()
    deadline = asyncio.get_event_loop().time() + read_timeout
    try:
        while len(done) < len(stream_ids):
            remaining = deadline - asyncio.get_event_loop().time()
            if remaining <= 0:
                break
            data = await asyncio.wait_for(reader.read(65535), timeout=remaining)
            if not data:
                break
            events = conn.receive_data(data)
            for event in events:
                if isinstance(event, h2.events.ResponseReceived):
                    sid = event.stream_id
                    hd = dict((k, v) for k, v in event.headers)
                    responses[sid].status = int(hd.get(":status", "0"))
                    responses[sid].headers = {
                        k: v for k, v in hd.items() if not k.startswith(":")
                    }
                elif isinstance(event, h2.events.DataReceived):
                    responses[event.stream_id].body += event.data
                    conn.acknowledge_received_data(
                        event.flow_controlled_length, event.stream_id,
                    )
                elif isinstance(event, h2.events.StreamEnded):
                    done.add(event.stream_id)
                    responses[event.stream_id].elapsed_ms = (
                        time.perf_counter() - t0
                    ) * 1000
                elif isinstance(event, h2.events.ConnectionTerminated):
                    break
            out = conn.data_to_send()
            if out:
                writer.write(out)
                await writer.drain()
    except asyncio.TimeoutError:
        pass
    finally:
        try:
            conn.close_connection()
            writer.write(conn.data_to_send())
            await writer.drain()
        except Exception:
            pass
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    return [responses[sid] for sid in stream_ids]


async def parallel_h1(
    target_url: str,
    requests: list[RaceRequest],
    *,
    verify_tls: bool = False,
) -> list[RaceResponse]:
    """HTTP/1.1 concurrent fallback: opens N sockets in parallel, sends
    the request on each, awaits responses. Not truly single-packet but
    still tight enough to expose most race conditions."""
    import aiohttp

    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    connector = aiohttp.TCPConnector(
        limit=len(requests), ssl=ctx, force_close=True,
    )
    responses: list[RaceResponse] = []
    async with aiohttp.ClientSession(connector=connector) as session:
        async def one(i: int, req: RaceRequest) -> RaceResponse:
            url = target_url.rstrip("/") + req.path
            try:
                t0 = time.perf_counter()
                async with session.request(
                    req.method, url, headers=req.headers, data=req.body,
                    timeout=aiohttp.ClientTimeout(total=15),
                ) as r:
                    body = await r.read()
                    return RaceResponse(
                        stream_id=i, status=r.status, body=body,
                        headers=dict(r.headers),
                        elapsed_ms=(time.perf_counter() - t0) * 1000,
                    )
            except Exception as e:
                return RaceResponse(stream_id=i, status=0, error=str(e))

        # Prep all coroutines then fire together
        tasks = [asyncio.create_task(one(i, r)) for i, r in enumerate(requests)]
        responses = await asyncio.gather(*tasks)
    return responses


async def burst(
    target_url: str,
    requests: list[RaceRequest],
    *,
    prefer_h2: bool = True,
    verify_tls: bool = False,
) -> list[RaceResponse]:
    """Best-effort race: try H2 single-packet, fall back to H1 parallel."""
    if prefer_h2 and _H2_OK:
        try:
            return await single_packet_h2(target_url, requests,
                                            verify_tls=verify_tls)
        except Exception:
            pass
    return await parallel_h1(target_url, requests, verify_tls=verify_tls)
