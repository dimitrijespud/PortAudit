"""Listening socket parsing, bind-scope classification, and /proc/<pid> enrichment."""

from __future__ import annotations

import ipaddress
import pathlib
import pwd
import re
from typing import Any

from .utils import find_bin, run_cmd

SS_PID_RE = re.compile(r'\("([^"]+)",pid=(\d+),')
SERVICE_RE = re.compile(r"([^/\s]+\.service)")

HIGH_RISK_PORTS: dict[int, str] = {
    21: "FTP (cleartext credentials)",
    23: "Telnet (unencrypted remote shell)",
    111: "rpcbind (NFS/RPC enumeration)",
    139: "NetBIOS/SMB",
    445: "SMB file sharing",
    2049: "NFS share export",
    2375: "Docker unencrypted API (root equivalent)",
    3306: "MySQL/MariaDB database",
    3389: "RDP remote desktop",
    5432: "PostgreSQL database",
    5900: "VNC remote desktop",
    6379: "Redis (often unauthenticated)",
    9200: "Elasticsearch HTTP API",
    11211: "Memcached (amplification / unauthenticated)",
    27017: "MongoDB database",
}


def parse_local_endpoint(endpoint: str) -> tuple[str, str | None, int | None]:
    """Parse an `ss` local endpoint into (address, interface_or_none, port_or_none)."""
    ep = (endpoint or "").strip()
    if not ep:
        return "", None, None

    if ep.startswith("["):
        end_bracket = ep.find("]")
        if end_bracket == -1:
            return ep, None, None
        addr = ep[1:end_bracket]
        rest = ep[end_bracket + 1 :]
        iface: str | None = None
        if rest.startswith("%"):
            if ":" in rest:
                zone_part, port_s = rest[1:].rsplit(":", 1)
                iface = zone_part or None
                port = int(port_s) if port_s.isdigit() else None
                return addr, iface, port
            return addr, rest[1:] or None, None
        if rest.startswith(":"):
            port_s = rest[1:]
            return addr, None, int(port_s) if port_s.isdigit() else None
        return addr, None, None

    if ":" not in ep:
        return ep, None, None
    addr_part, port_s = ep.rsplit(":", 1)
    port = int(port_s) if port_s.isdigit() else None
    iface = None
    if "%" in addr_part:
        addr, zone = addr_part.split("%", 1)
        iface = zone or None
    else:
        addr = addr_part
    return addr, iface, port


def classify_bind_scope(addr: str, iface: str | None = None) -> str:
    """Classify a socket bind address as loopback, multicast, any, or lan."""
    clean_addr = (addr or "").strip()
    if iface == "lo":
        return "loopback"
    if clean_addr == "*":
        return "lan" if iface else "any"
    try:
        ip_obj = ipaddress.ip_address(clean_addr)
    except ValueError:
        return "any" if clean_addr in {"0.0.0.0", "::"} and not iface else "lan"

    if ip_obj.is_loopback:
        return "loopback"
    if ip_obj.is_multicast:
        return "multicast"
    if ip_obj.is_unspecified:
        return "lan" if iface else "any"
    return "lan"


def _read_text_quiet(path: pathlib.Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def enrich_pid_info(pid: int | None) -> dict[str, Any]:
    """Read process user, systemd service unit, and truncated cmdline from /proc/<pid>."""
    if not pid:
        return {"user": "", "unit": None, "cmdline": ""}

    pid_dir = pathlib.Path("/proc") / str(pid)
    if not pid_dir.is_dir():
        return {"user": "", "unit": None, "cmdline": ""}

    try:
        uid = pid_dir.stat().st_uid
        try:
            user = pwd.getpwuid(uid).pw_name
        except KeyError:
            user = str(uid)
    except OSError:
        user = ""

    cgroup = _read_text_quiet(pid_dir / "cgroup")
    unit_matches = SERVICE_RE.findall(cgroup)
    unit = unit_matches[-1] if unit_matches else None

    try:
        raw_cmd = (pid_dir / "cmdline").read_bytes()
        cmdline = raw_cmd.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
        if len(cmdline) > 120:
            cmdline = cmdline[:117] + "..."
    except OSError:
        cmdline = ""

    return {"user": user, "unit": unit, "cmdline": cmdline}


def parse_ss_output(output: str, enrich: bool = True) -> list[dict[str, Any]]:
    """Parse `ss -tulpnH` output into deduplicated listening socket records."""
    records: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str | None, int, int | None]] = set()
    pid_cache: dict[int, dict[str, Any]] = {}

    for line in output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split()
        if len(parts) < 5:
            continue
        proto = parts[0].lower()
        if proto not in {"tcp", "udp"}:
            continue
        addr, iface, port = parse_local_endpoint(parts[4])
        if port is None:
            continue

        rest = " ".join(parts[6:]) if len(parts) > 6 else ""
        m = SS_PID_RE.search(rest)
        proc_name = m.group(1) if m else ""
        pid = int(m.group(2)) if m else None

        dedup_key = (proto, addr, iface, port, pid)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)

        if enrich and pid is not None:
            if pid not in pid_cache:
                pid_cache[pid] = enrich_pid_info(pid)
            pinfo = pid_cache[pid]
        else:
            pinfo = {"user": "", "unit": None, "cmdline": ""}

        scope = classify_bind_scope(addr, iface)
        records.append(
            {
                "proto": proto,
                "addr": addr,
                "iface": iface,
                "port": port,
                "scope": scope,
                "process": proc_name,
                "pid": pid,
                "user": pinfo["user"],
                "unit": pinfo["unit"],
                "cmdline": pinfo["cmdline"],
                "risk_label": HIGH_RISK_PORTS.get(port),
            }
        )

    records.sort(key=lambda r: (r["proto"], r["port"], r["scope"], r["addr"]))
    return records


def get_listening_sockets(
    tcp: bool = True,
    udp: bool = True,
    enrich: bool = True,
) -> dict[str, Any]:
    """Query listening TCP/UDP sockets using `ss`."""
    ss_bin = find_bin("ss")
    if not ss_bin:
        return {"sockets": [], "error": "ss binary not found (install iproute2)"}

    flags = "-lpnH"
    if tcp and udp:
        flags = "-tulpnH"
    elif tcp:
        flags = "-tlpnH"
    elif udp:
        flags = "-ulpnH"

    rc, out, err = run_cmd([ss_bin, flags], timeout=5.0)
    if rc != 0 and not out.strip():
        return {"sockets": [], "error": err.strip() or f"ss exited with code {rc}"}

    return {"sockets": parse_ss_output(out, enrich=enrich), "error": None}
