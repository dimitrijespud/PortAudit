"""Root-cause and security risk correlation engine for PortAudit."""

from __future__ import annotations

import dataclasses
from typing import Any


@dataclasses.dataclass
class Diagnosis:
    code: str
    severity: str  # ok | info | warn | critical
    confidence: str  # high | medium | low
    title: str
    explanation: str
    actions: list[str] = dataclasses.field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def diagnose_scan(sockets: list[dict[str, Any]], fw: dict[str, Any]) -> list[Diagnosis]:
    """Correlate listening sockets and firewall state into prioritized exposure findings."""
    findings: list[Diagnosis] = []
    net_sockets = [s for s in sockets if s.get("scope") not in {"loopback", "multicast"}]
    exposed = [s for s in sockets if s.get("exposure") == "exposed"]
    unknown_fw = [s for s in sockets if s.get("exposure") == "unknown-fw"]
    high_risk_exposed = [s for s in exposed if s.get("risk_label")]
    high_risk_unknown = [s for s in unknown_fw if s.get("risk_label")]

    if high_risk_exposed:
        summary = ", ".join(
            f"{s['proto']}/{s['port']} ({s['risk_label']})"
            for s in high_risk_exposed[:5]
        )
        findings.append(
            Diagnosis(
                code="HIGH_RISK_PORT_EXPOSED",
                severity="critical",
                confidence="high",
                title=f"{len(high_risk_exposed)} high-risk port(s) exposed to the network",
                explanation=f"Exposed sensitive service(s): {summary}.",
                actions=[
                    "Bind internal services to 127.0.0.1 / ::1 when remote access is not required.",
                    "Or restrict access with firewall rules (e.g. `sudo ufw deny <port>` or allow only your LAN CIDR).",
                ],
            )
        )
    elif high_risk_unknown:
        summary = ", ".join(
            f"{s['proto']}/{s['port']} ({s['risk_label']})"
            for s in high_risk_unknown[:5]
        )
        findings.append(
            Diagnosis(
                code="HIGH_RISK_PORT_UNVERIFIED",
                severity="warn",
                confidence="medium",
                title=f"{len(high_risk_unknown)} sensitive port(s) listening on network (firewall unchecked)",
                explanation=f"Detected {summary}, but firewall rules could not be read without root privileges.",
                actions=["Re-run with sudo to verify firewall blocking: sudo pau exposed"],
            )
        )

    if fw.get("status") in {"inactive", "none"} and net_sockets:
        findings.append(
            Diagnosis(
                code="FIREWALL_INACTIVE",
                severity="warn",
                confidence="high",
                title="No active host firewall detected",
                explanation=(
                    f"{len(net_sockets)} non-loopback socket(s) are listening without ufw/firewalld/nftables filtering."
                ),
                actions=[
                    "Enable a host firewall (Ubuntu/Debian: `sudo ufw default deny incoming && sudo ufw enable`).",
                ],
            )
        )
    elif fw.get("status") == "permission_denied":
        findings.append(
            Diagnosis(
                code="FIREWALL_UNCHECKED_PERMS",
                severity="info",
                confidence="high",
                title="Firewall rules could not be read without root privileges",
                explanation=fw.get("note") or "Run `sudo pau` to correlate sockets with active firewall rules.",
                actions=["Run: sudo pau"],
            )
        )

    other_exposed = [s for s in exposed if not s.get("risk_label")]
    if other_exposed:
        ports_txt = ", ".join(sorted({f"{s['proto']}/{s['port']}" for s in other_exposed})[:8])
        findings.append(
            Diagnosis(
                code="EXPOSED_NETWORK_PORTS",
                severity="info",
                confidence="high",
                title=f"{len(other_exposed)} network-exposed socket(s) allowed by firewall/policy",
                explanation=f"Ports: {ports_txt}.",
                actions=["Review intentional services with `pau exposed` and save a baseline: `pau snapshot`"],
            )
        )

    if not findings:
        findings.append(
            Diagnosis(
                code="HEALTHY",
                severity="ok",
                confidence="high",
                title="No exposed high-risk ports detected",
                explanation="Listening sockets and active firewall rules look healthy.",
                actions=[],
            )
        )

    return findings


def diagnose_diff(diff: dict[str, Any]) -> list[Diagnosis]:
    """Classify baseline drift findings into prioritized alerts."""
    findings: list[Diagnosis] = []
    added = diff.get("added") or []
    removed = diff.get("removed") or []
    exp_changed = diff.get("exposure_changed") or []
    proc_changed = diff.get("process_changed") or []
    fw_changed = diff.get("firewall_changed", False)

    new_exposed = [a for a in added if a.get("exposure") == "exposed"]
    new_unknown = [a for a in added if a.get("exposure") == "unknown-fw"]
    escalated = [c for c in exp_changed if c.get("escalated")]

    if new_exposed:
        ports = ", ".join(f"{a['proto']}/{a['port']}" for a in new_exposed[:6])
        findings.append(
            Diagnosis(
                code="BASELINE_NEW_EXPOSED_PORT",
                severity="critical",
                confidence="high",
                title=f"{len(new_exposed)} new exposed port(s) since baseline",
                explanation=f"Newly exposed: {ports}.",
                actions=["Confirm these listeners are intentional and update the baseline only after review."],
            )
        )
    elif new_unknown:
        ports = ", ".join(f"{a['proto']}/{a['port']}" for a in new_unknown[:6])
        findings.append(
            Diagnosis(
                code="BASELINE_NEW_EXPOSED_PORT",
                severity="warn",
                confidence="medium",
                title=f"{len(new_unknown)} new network port(s) added (firewall unchecked)",
                explanation=f"Newly listening: {ports}.",
                actions=["Re-run with `sudo pau diff` to verify firewall protection."],
            )
        )

    if escalated:
        ports = ", ".join(
            f"{c['proto']}/{c['port']} ({c['before_exposure']} -> {c['after_exposure']})"
            for c in escalated[:5]
        )
        findings.append(
            Diagnosis(
                code="BASELINE_EXPOSURE_ESCALATED",
                severity="critical",
                confidence="high",
                title=f"{len(escalated)} port(s) became more exposed since baseline",
                explanation=f"Escalated exposure: {ports}.",
                actions=["Investigate bind address or firewall changes immediately."],
            )
        )

    if fw_changed:
        findings.append(
            Diagnosis(
                code="BASELINE_FIREWALL_DRIFT",
                severity="warn",
                confidence="high",
                title="Firewall backend, status, or default policy changed",
                explanation="; ".join(diff.get("firewall_changes") or []),
                actions=["Verify firewall change with `sudo pau firewall`."],
            )
        )

    if not findings and (added or removed or exp_changed or proc_changed):
        findings.append(
            Diagnosis(
                code="BASELINE_DRIFT_DETECTED",
                severity="info",
                confidence="high",
                title="Non-critical socket drift detected since baseline",
                explanation=(
                    f"Added={len(added)}, removed={len(removed)}, "
                    f"exposure_changed={len(exp_changed)}, process_changed={len(proc_changed)}."
                ),
                actions=["If expected, save a refreshed baseline with `pau snapshot`."],
            )
        )

    if not findings:
        findings.append(
            Diagnosis(
                code="BASELINE_MATCH",
                severity="ok",
                confidence="high",
                title="No socket or firewall drift detected since baseline",
                explanation="Current listening ports and firewall state match the saved baseline.",
                actions=[],
            )
        )

    return findings
