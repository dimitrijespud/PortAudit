"""Firewall parsing (ufw, firewalld, nftables) and effective port exposure evaluation."""

from __future__ import annotations

import os
import re
from typing import Any

from .utils import find_bin, run_cmd

SERVICE_PORTS: dict[str, list[tuple[str, int, int]]] = {
    "openssh": [("tcp", 22, 22)],
    "ssh": [("tcp", 22, 22)],
    "http": [("tcp", 80, 80)],
    "https": [("tcp", 443, 443)],
    "nginx full": [("tcp", 80, 80), ("tcp", 443, 443)],
    "nginx http": [("tcp", 80, 80)],
    "nginx https": [("tcp", 443, 443)],
    "apache full": [("tcp", 80, 80), ("tcp", 443, 443)],
    "apache": [("tcp", 80, 80)],
    "samba": [("tcp", 139, 139), ("tcp", 445, 445), ("udp", 137, 138)],
    "ipp": [("tcp", 631, 631), ("udp", 631, 631)],
    "dns": [("tcp", 53, 53), ("udp", 53, 53)],
    "dhcp": [("udp", 67, 68)],
    "dhcpv6-client": [("udp", 546, 546)],
    "mdns": [("udp", 5353, 5353)],
    "ntp": [("udp", 123, 123)],
    "smtp": [("tcp", 25, 25)],
    "cockpit": [("tcp", 9090, 9090)],
}

UFW_DEFAULT_RE = re.compile(r"Default:\s*(deny|allow|reject)\s*\(incoming\)", re.IGNORECASE)
UFW_RULE_RE = re.compile(
    r"^(?P<to>.+?)\s+(?P<action>ALLOW|DENY|REJECT|LIMIT)(?:\s+IN)?\s+(?P<src>.+)$",
    re.IGNORECASE,
)
PORT_SPEC_RE = re.compile(r"^(?P<ports>[\d,:]+)(?:/(?P<proto>tcp|udp))?$", re.IGNORECASE)
NFT_POLICY_RE = re.compile(r"hook\s+input\b[^\n]*?\bpolicy\s+(accept|drop)\b", re.IGNORECASE)
NFT_RULE_RE = re.compile(
    r"\b(?P<proto>tcp|udp)\s+dport\s+(?P<ports>\{[^}]+\}|\d+(?:-\d+)?)\s+.*?\b(?P<action>accept|drop|reject)\b",
    re.IGNORECASE,
)

PERM_MARKERS = (
    "you need to be root",
    "permission denied",
    "operation not permitted",
    "must be root",
    "netlink: error",
)


def _is_anywhere(source: str) -> bool:
    s = (source or "").strip().lower()
    return s in {"anywhere", "anywhere (v6)", "0.0.0.0/0", "::/0", "*"}


def _expand_port_tokens(spec: str, proto: str) -> list[tuple[str, int, int]]:
    out: list[tuple[str, int, int]] = []
    for tok in re.split(r"[,]", spec):
        t = tok.strip()
        if not t:
            continue
        if ":" in t:
            a, b = t.split(":", 1)
            if a.isdigit() and b.isdigit():
                out.append((proto, int(a), int(b)))
        elif "-" in t:
            a, b = t.split("-", 1)
            if a.isdigit() and b.isdigit():
                out.append((proto, int(a), int(b)))
        elif t.isdigit():
            val = int(t)
            out.append((proto, val, val))
    return out


def parse_ufw_status(output: str) -> dict[str, Any]:
    """Parse `ufw status verbose` output into unified firewall state."""
    lower = (output or "").lower()
    if "status: inactive" in lower:
        return {
            "backend": "ufw",
            "status": "inactive",
            "default_incoming": "allow",
            "rules": [],
            "note": None,
        }

    default_in = "deny"
    dm = UFW_DEFAULT_RE.search(output or "")
    if dm:
        default_in = dm.group(1).lower()

    rules: list[dict[str, Any]] = []
    in_table = False
    for raw_line in (output or "").splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        if stripped.startswith("--"):
            in_table = True
            continue
        if not in_table:
            continue
        if "OUT " in stripped and "IN " not in stripped:
            continue

        m = UFW_RULE_RE.match(stripped)
        if not m:
            continue
        to_field = re.sub(r"\s*\(v6\)\s*", "", m.group("to"), flags=re.IGNORECASE).strip()
        action = m.group("action").lower()
        source = m.group("src").strip()
        anywhere = _is_anywhere(source)

        pm = PORT_SPEC_RE.match(to_field)
        if pm:
            proto = (pm.group("proto") or "any").lower()
            for p_proto, p_start, p_end in _expand_port_tokens(pm.group("ports"), proto):
                rules.append(
                    {
                        "action": action,
                        "proto": p_proto,
                        "port_start": p_start,
                        "port_end": p_end,
                        "source": source,
                        "is_anywhere": anywhere,
                        "raw": stripped,
                    }
                )
        else:
            svc_key = to_field.lower()
            for p_proto, p_start, p_end in SERVICE_PORTS.get(svc_key, []):
                rules.append(
                    {
                        "action": action,
                        "proto": p_proto,
                        "port_start": p_start,
                        "port_end": p_end,
                        "source": source,
                        "is_anywhere": anywhere,
                        "raw": stripped,
                    }
                )

    return {
        "backend": "ufw",
        "status": "active",
        "default_incoming": default_in,
        "rules": rules,
        "note": None,
    }


def parse_firewalld_output(output: str) -> dict[str, Any]:
    """Parse `firewall-cmd --list-all` output into unified firewall state."""
    rules: list[dict[str, Any]] = []
    for line in (output or "").splitlines():
        stripped = line.strip()
        if stripped.startswith("ports:"):
            val = stripped.split(":", 1)[1].strip()
            for tok in val.split():
                if "/" not in tok:
                    continue
                port_part, proto = tok.split("/", 1)
                for p_proto, p_start, p_end in _expand_port_tokens(port_part, proto.lower()):
                    rules.append(
                        {
                            "action": "allow",
                            "proto": p_proto,
                            "port_start": p_start,
                            "port_end": p_end,
                            "source": "Anywhere",
                            "is_anywhere": True,
                            "raw": f"port {tok}",
                        }
                    )
        elif stripped.startswith("services:"):
            val = stripped.split(":", 1)[1].strip()
            for svc in val.split():
                for p_proto, p_start, p_end in SERVICE_PORTS.get(svc.lower(), []):
                    rules.append(
                        {
                            "action": "allow",
                            "proto": p_proto,
                            "port_start": p_start,
                            "port_end": p_end,
                            "source": "Anywhere",
                            "is_anywhere": True,
                            "raw": f"service {svc}",
                        }
                    )

    return {
        "backend": "firewalld",
        "status": "active",
        "default_incoming": "reject",
        "rules": rules,
        "note": None,
    }


def parse_nft_ruleset(output: str) -> dict[str, Any]:
    """Parse `nft list ruleset` input hook policy and simple dport rules."""
    pm = NFT_POLICY_RE.search(output or "")
    default_in = pm.group(1).lower() if pm else "unknown"
    rules: list[dict[str, Any]] = []

    for line in (output or "").splitlines():
        stripped = line.strip()
        m = NFT_RULE_RE.search(stripped)
        if not m:
            continue
        proto = m.group("proto").lower()
        ports_raw = m.group("ports").strip("{}")
        action_raw = m.group("action").lower()
        action = "allow" if action_raw == "accept" else action_raw
        # Only mark as restricted if explicit saddr restriction appears.
        is_anywhere = "saddr" not in stripped.lower()
        source = "Anywhere" if is_anywhere else "restricted-saddr"
        for p_proto, p_start, p_end in _expand_port_tokens(ports_raw.replace(" ", ""), proto):
            rules.append(
                {
                    "action": action,
                    "proto": p_proto,
                    "port_start": p_start,
                    "port_end": p_end,
                    "source": source,
                    "is_anywhere": is_anywhere,
                    "raw": stripped,
                }
            )

    return {
        "backend": "nftables",
        "status": "active" if (pm or rules) else "inactive",
        "default_incoming": default_in,
        "rules": rules,
        "note": None,
    }


def get_firewall_state() -> dict[str, Any]:
    """Detect active firewall backend (ufw, firewalld, nftables) and parse rules."""
    perm_note: str | None = None

    ufw_bin = find_bin("ufw")
    if ufw_bin:
        rc, out, err = run_cmd([ufw_bin, "status", "verbose"], timeout=4.0)
        combined = f"{out}\n{err}".strip()
        if rc == 0 and "status:" in out.lower():
            return parse_ufw_status(out)
        if any(m in combined.lower() for m in PERM_MARKERS) or (os.geteuid() != 0 and rc != 0):
            perm_note = "ufw requires root privileges (run: sudo pau)."

    fw_bin = find_bin("firewall-cmd")
    if fw_bin:
        rc_s, out_s, err_s = run_cmd([fw_bin, "--state"], timeout=3.0)
        if rc_s == 0 and "running" in out_s.lower():
            rc_l, out_l, err_l = run_cmd([fw_bin, "--list-all"], timeout=4.0)
            if rc_l == 0:
                return parse_firewalld_output(out_l)
            if any(m in f"{out_l} {err_l}".lower() for m in PERM_MARKERS):
                perm_note = "firewall-cmd requires root privileges (run: sudo pau)."
        elif any(m in f"{out_s} {err_s}".lower() for m in PERM_MARKERS):
            perm_note = "firewall-cmd requires root privileges (run: sudo pau)."

    nft_bin = find_bin("nft")
    if nft_bin:
        rc_n, out_n, err_n = run_cmd([nft_bin, "list", "ruleset"], timeout=4.0)
        if rc_n == 0 and out_n.strip():
            return parse_nft_ruleset(out_n)
        if any(m in f"{out_n} {err_n}".lower() for m in PERM_MARKERS):
            perm_note = perm_note or "nftables requires root privileges (run: sudo pau)."

    if perm_note:
        return {
            "backend": "ufw" if ufw_bin else ("firewalld" if fw_bin else "nftables"),
            "status": "permission_denied",
            "default_incoming": "unknown",
            "rules": [],
            "note": perm_note,
        }

    return {
        "backend": "none",
        "status": "none",
        "default_incoming": "allow",
        "rules": [],
        "note": "No active firewall detected (ufw/firewalld/nftables).",
    }


def evaluate_port_exposure(sock: dict[str, Any], fw: dict[str, Any]) -> dict[str, str]:
    """Cross-reference a listening socket with firewall state to compute effective exposure."""
    scope = sock.get("scope", "any")
    proto = sock.get("proto", "tcp").lower()
    port = int(sock.get("port") or 0)

    if scope == "loopback":
        return {"exposure": "local-only", "reason": "Bound to loopback interface"}
    if scope == "multicast":
        return {"exposure": "multicast", "reason": "Multicast listener"}

    fw_status = fw.get("status", "none")
    if fw_status in {"inactive", "none"}:
        return {"exposure": "exposed", "reason": f"Listening on {scope} with no active firewall"}
    if fw_status == "permission_denied":
        return {"exposure": "unknown-fw", "reason": "Listening on network (firewall check requires sudo)"}

    for rule in fw.get("rules") or []:
        r_proto = rule.get("proto", "any")
        if r_proto not in {"any", proto}:
            continue
        if rule["port_start"] <= port <= rule["port_end"]:
            action = rule["action"]
            if action in {"allow", "limit"}:
                if rule.get("is_anywhere"):
                    return {"exposure": "exposed", "reason": f"Allowed by firewall rule ({rule['raw']})"}
                return {
                    "exposure": "restricted",
                    "reason": f"Restricted to {rule['source']} ({rule['raw']})",
                }
            if action in {"deny", "reject", "drop"}:
                return {"exposure": "blocked", "reason": f"Blocked by firewall rule ({rule['raw']})"}

    default_in = fw.get("default_incoming", "unknown")
    if default_in == "allow":
        return {"exposure": "exposed", "reason": "Default incoming firewall policy is allow"}
    if default_in in {"deny", "drop", "reject"}:
        return {"exposure": "blocked", "reason": f"Blocked by default incoming policy ({default_in})"}
    return {"exposure": "unknown-fw", "reason": "Firewall default incoming policy could not be determined"}
