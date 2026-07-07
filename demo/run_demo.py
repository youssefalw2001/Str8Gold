#!/usr/bin/env python3
"""Self-contained KeyHunter demo.

Generates a fresh Solana keypair, seeds bundle.js from the template, starts
an ephemeral HTTP server, points KeyHunter at it, prints the output, and
tears everything down. Nothing about this run is persisted to git.

Usage:
    python demo/run_demo.py
    python demo/run_demo.py --port 9999
"""
from __future__ import annotations

import argparse
import atexit
import base58
import json
import pathlib
import shutil
import signal
import socket
import subprocess
import sys
import time
from urllib.request import urlopen

import nacl.signing


DEMO_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = DEMO_DIR.parent
TEMPLATE = DEMO_DIR / "bundle.template.js"
BUNDLE = DEMO_DIR / "bundle.js"
REPORT = DEMO_DIR / "report.json"


def _seed_bundle() -> str:
    sk = nacl.signing.SigningKey.generate()
    kp = sk.encode() + sk.verify_key.encode()
    b58 = base58.b58encode(kp).decode()
    arr = "[" + ",".join(str(b) for b in kp) + "]"
    text = TEMPLATE.read_text()
    text = text.replace("__SOL_B58__", b58).replace("__SOL_ARRAY__", arr)
    BUNDLE.write_text(text)
    return base58.b58encode(sk.verify_key.encode()).decode()


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_for_ready(port: int, timeout: float = 5.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urlopen(f"http://localhost:{port}/", timeout=0.5) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.1)
    raise TimeoutError(f"demo server never came up on {port}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=None,
                        help="Server port (default: ephemeral).")
    parser.add_argument("--keep", action="store_true",
                        help="Do not delete bundle.js / report.json on exit.")
    parser.add_argument("--no-onchain", action="store_true", default=True,
                        help="Skip Solana/EVM balance checks (default on).")
    ns = parser.parse_args(argv)

    pubkey = _seed_bundle()
    print(f"[demo] seeded fresh Solana pubkey: {pubkey}")

    port = ns.port or _pick_free_port()
    server = subprocess.Popen(
        [sys.executable, "-m", "http.server", str(port),
         "--directory", str(DEMO_DIR), "--bind", "127.0.0.1"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )

    def _cleanup() -> None:
        if server.poll() is None:
            server.send_signal(signal.SIGTERM)
            try:
                server.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                server.kill()
        if not ns.keep:
            for p in (BUNDLE, REPORT):
                if p.exists():
                    p.unlink()
    atexit.register(_cleanup)

    try:
        _wait_for_ready(port)
        print(f"[demo] server up on http://127.0.0.1:{port}/")

        cmd = [sys.executable, "-m", "keyhunter",
               f"http://127.0.0.1:{port}/",
               "--json", str(REPORT)]
        if ns.no_onchain:
            cmd.append("--no-onchain")

        print(f"[demo] running: {' '.join(cmd)}\n")
        rc = subprocess.call(cmd, cwd=str(REPO_ROOT))

        if REPORT.exists():
            payload = json.loads(REPORT.read_text())
            for target, leaks in payload.items():
                summary: dict[str, int] = {}
                for l in leaks:
                    summary[l["confidence"]] = summary.get(l["confidence"], 0) + 1
                print(f"\n[demo] {target}: {len(leaks)} leaks — {summary}")
                for l in leaks:
                    addr = l.get("address") or "-"
                    print(f"  [{l['confidence']:16s}] "
                          f"{l['kind']:20s} -> {addr}")
        return rc
    finally:
        _cleanup()


if __name__ == "__main__":
    sys.exit(main())
