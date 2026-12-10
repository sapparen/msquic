#!/usr/bin/env python3
from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path


def proc_kb(pid: int, field: str) -> int:
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith(field + ":"):
            return int(line.split()[1])
    raise RuntimeError(f"missing {field} for pid {pid}")


def main() -> int:
    if len(sys.argv) != 4:
        print("usage: run-ack-replay.py SERVER_DIR ATTACKER_DIR OUTPUT_DIR", file=sys.stderr)
        return 2
    server_dir, attacker_dir, output_dir = map(Path, sys.argv[1:])
    output_dir.mkdir(parents=True, exist_ok=True)
    server_bin = server_dir / "build-release/bin/Release/quicsample"
    attacker_bin = attacker_dir / "build-release/bin/Release/quicsample"
    cert = output_dir / "server.crt"
    key = output_dir / "server.key"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(key), "-out", str(cert), "-days", "1",
        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    server_log = (output_dir / "server.log").open("wb")
    server = subprocess.Popen(
        [str(server_bin), "-server", f"-cert_file:{cert}", f"-key_file:{key}"],
        stdin=subprocess.PIPE, stdout=server_log, stderr=subprocess.STDOUT)
    clients: list[subprocess.Popen[bytes]] = []
    rows: list[tuple[int, int, int]] = []
    try:
        time.sleep(1)
        env = os.environ.copy()
        env["MSQUIC_RESEARCH_SUPPRESS_ACKS"] = "1"
        for index in range(20):
            target = (output_dir / "client-1.log").open("wb") if index == 0 else subprocess.DEVNULL
            clients.append(subprocess.Popen([
                "timeout", "30s", str(attacker_bin), "-client", "-unsecure",
                "-target:localhost", "-keep_alive_ms:1",
            ], env=env, stdout=target, stderr=subprocess.STDOUT))
        start = time.monotonic()
        for sample in range(7):
            target_time = sample * 5
            while time.monotonic() - start < target_time:
                time.sleep(0.05)
            if server.poll() is not None:
                raise RuntimeError(f"server exited early with {server.returncode}")
            rows.append((target_time, proc_kb(server.pid, "VmRSS"), proc_kb(server.pid, "VmData")))
        for client in clients:
            client.wait(timeout=10)
        time.sleep(1)
    finally:
        for client in clients:
            if client.poll() is None:
                client.terminate()
        if server.poll() is None and server.stdin is not None:
            try:
                server.stdin.write(b"\n")
                server.stdin.flush()
            except BrokenPipeError:
                pass
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.terminate()
            server.wait(timeout=5)
        server_log.close()

    metrics = output_dir / "metrics.tsv"
    metrics.write_text("elapsed_s\trss_kb\tvmdata_kb\n" + "".join(f"{t}\t{rss}\t{data}\n" for t, rss, data in rows))
    growth = rows[-1][1] - rows[0][1]
    (output_dir / "summary.txt").write_text(
        f"clients=20\nkeep_alive_ms=1\nack_suppression_after_s=3\n"
        f"duration_s=30\nrss_growth_kb={growth}\nserver_exit={server.returncode}\n")
    print(metrics.read_text())
    print((output_dir / "summary.txt").read_text())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
