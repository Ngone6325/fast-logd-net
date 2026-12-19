from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

import pytest

import fast_logd


@dataclass
class DaemonHandle:
    addr: str
    log_dir: Path
    default_log: Path
    proc: subprocess.Popen[bytes]


def _find_daemon_binary() -> Path:
    exe_name = "fast-logd.exe" if os.name == "nt" else "fast-logd"
    direct = Path(sys.executable).parent / exe_name
    if direct.is_file():
        return direct
    found = shutil.which("fast-logd")
    if found:
        return Path(found)
    raise FileNotFoundError("fast-logd daemon binary not found in environment")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_tcp(addr: str, timeout: float = 5.0) -> None:
    host, port_s = addr.rsplit(":", 1)
    port = int(port_s)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.03)
    raise TimeoutError(f"fast-logd did not become ready on {addr}")


@pytest.fixture
def daemon(tmp_path: Path) -> Iterator[DaemonHandle]:
    binary = _find_daemon_binary()
    log_dir = tmp_path / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    default_log = log_dir / "default.log"
    addr = f"127.0.0.1:{_free_port()}"

    proc = subprocess.Popen(
        [
            str(binary),
            "--bind",
            addr,
            "--output",
            str(default_log),
            "--allowed-dir",
            str(log_dir),
            "--flush-ms",
            "10",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    try:
        _wait_tcp(addr)
        yield DaemonHandle(addr=addr, log_dir=log_dir, default_log=default_log, proc=proc)
    finally:
        fast_logd.close(2000)
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
