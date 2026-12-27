"""Listener discovery: which processes are listening, and where?

Linux reads /proc directly (no root, no external tools). Windows parses
`netstat -ano` + `tasklist`. macOS parses `lsof`. Every parser is a pure
function so it can be unit-tested with captured output.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import os
import platform
import re
import subprocess
from pathlib import Path

from .models import Listener


def bind_scope(address: str) -> str:
    if address in {"0.0.0.0", "::", "*", ""}:
        return "all-interfaces"
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return "unknown"
    if ip.is_loopback:
        return "loopback"
    if ip.is_unspecified:
        return "all-interfaces"
    return "network"


def _listener(address: str, port: int, pid: int | None = None, process: str = "") -> Listener:
    return Listener(address=address, port=port, pid=pid, process=process,
                    bind_scope=bind_scope(address))


# ---------------------------------------------------------------- Linux ----
def _hex_ip_to_str(hex_ip: str, version: int) -> str:
    raw = bytes.fromhex(hex_ip)
    if version == 4:
        return ".".join(str(b) for b in reversed(raw))
    # /proc/net/tcp6 stores four little-endian 32-bit words.
    fixed = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
    return str(ipaddress.IPv6Address(fixed))


def parse_proc_net_tcp(text: str, version: int = 4) -> list[tuple[str, int, str]]:
    """Return (address, port, inode) for LISTEN sockets (state 0A)."""
    rows: list[tuple[str, int, str]] = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 10 or parts[3] != "0A":
            continue
        hex_ip, hex_port = parts[1].rsplit(":", 1)
        rows.append((_hex_ip_to_str(hex_ip, version), int(hex_port, 16), parts[9]))
    return rows


def _linux_inode_owners() -> dict[str, tuple[int, str]]:
    owners: dict[str, tuple[int, str]] = {}
    proc = Path("/proc")
    for pid_dir in proc.iterdir():
        if not pid_dir.name.isdigit():
            continue
        try:
            process = (pid_dir / "comm").read_text().strip()
            for fd in (pid_dir / "fd").iterdir():
                try:
                    target = os.readlink(fd)
                except OSError:
                    continue
                match = re.fullmatch(r"socket:\[(\d+)\]", target)
                if match:
                    owners[match.group(1)] = (int(pid_dir.name), process)
        except OSError:
            continue  # other users' processes: listener still reported
    return owners


def discover_linux() -> list[Listener]:
    owners = _linux_inode_owners()
    listeners: list[Listener] = []
    for filename, version in (("/proc/net/tcp", 4), ("/proc/net/tcp6", 6)):
        try:
            text = Path(filename).read_text()
        except OSError:
            continue
        for address, port, inode in parse_proc_net_tcp(text, version):
            pid, process = owners.get(inode, (None, ""))
            listeners.append(_listener(address, port, pid, process))
    return listeners


# -------------------------------------------------------------- Windows ----
def parse_windows_netstat(text: str) -> list[tuple[str, int, int]]:
    rows: list[tuple[str, int, int]] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0].upper() != "TCP" or parts[3].upper() != "LISTENING":
            continue
        local = parts[1]
        if local.startswith("["):
            address, _, port = local.rpartition("]:")
            address = address.lstrip("[")
        else:
            address, _, port = local.rpartition(":")
        try:
            rows.append((address, int(port), int(parts[4])))
        except ValueError:
            continue
    return rows


def parse_windows_tasklist(text: str) -> dict[int, str]:
    names: dict[int, str] = {}
    for row in csv.reader(io.StringIO(text)):
        if len(row) >= 2 and row[1].strip().isdigit():
            names[int(row[1])] = row[0]
    return names


def discover_windows() -> list[Listener]:
    netstat = subprocess.run(["netstat", "-ano", "-p", "TCP"],
                             capture_output=True, text=True, timeout=20)
    try:
        tasklist = subprocess.run(["tasklist", "/FO", "CSV", "/NH"],
                                  capture_output=True, text=True, timeout=20)
        names = parse_windows_tasklist(tasklist.stdout)
    except Exception:
        names = {}
    return [_listener(addr, port, pid, names.get(pid, ""))
            for addr, port, pid in parse_windows_netstat(netstat.stdout)]


# ---------------------------------------------------------------- macOS ----
def parse_macos_lsof(text: str) -> list[tuple[str, int, int, str]]:
    rows: list[tuple[str, int, int, str]] = []
    for line in text.splitlines()[1:]:
        if "(LISTEN)" not in line:
            continue
        parts = line.split()
        if len(parts) < 9:
            continue
        process, pid = parts[0], parts[1]
        name = parts[8]
        address, _, port = name.rpartition(":")
        try:
            rows.append((address.strip("[]"), int(port), int(pid), process))
        except ValueError:
            continue
    return rows


def discover_macos() -> list[Listener]:
    out = subprocess.run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"],
                         capture_output=True, text=True, timeout=20)
    return [_listener(addr, port, pid, proc)
            for addr, port, pid, proc in parse_macos_lsof(out.stdout)]


def discover_listeners() -> list[Listener]:
    system = platform.system()
    if system == "Linux":
        found = discover_linux()
    elif system == "Windows":
        found = discover_windows()
    elif system == "Darwin":
        found = discover_macos()
    else:
        raise RuntimeError(f"Listener discovery is not supported on {system} yet")
    # De-duplicate IPv4/IPv6 twins of the same process+port.
    seen: set[tuple[int, int | None, str]] = set()
    unique: list[Listener] = []
    for item in sorted(found, key=lambda x: (x.port, x.address)):
        key = (item.port, item.pid, item.bind_scope)
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    return unique
