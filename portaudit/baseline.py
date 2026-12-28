"""JSON baseline snapshots and drift diffing for PortAudit."""

from __future__ import annotations

import datetime as dt
import json
import pathlib
from typing import Any

from .utils import default_data_dir

_EXPOSURE_RANK = {
    "local-only": 0,
    "multicast": 0,
    "blocked": 1,
    "restricted": 2,
    "unknown-fw": 3,
    "exposed": 4,
}


def _baselines_dir(data_dir: pathlib.Path | None = None) -> pathlib.Path:
    base = data_dir if data_dir is not None else default_data_dir()
    return base / "baselines"


def save_baseline(
    sockets: list[dict[str, Any]],
    firewall: dict[str, Any],
    label: str | None = None,
    data_dir: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Persist current sockets and firewall summary to a timestamped JSON baseline."""
    now = dt.datetime.now(dt.timezone.utc)
    baseline = {
        "timestamp": now.isoformat(),
        "label": label or "",
        "firewall": {
            "backend": firewall.get("backend"),
            "status": firewall.get("status"),
            "default_incoming": firewall.get("default_incoming"),
            "rule_count": len(firewall.get("rules") or []),
        },
        "sockets": sockets,
    }
    bdir = _baselines_dir(data_dir)
    bdir.mkdir(parents=True, exist_ok=True)
    out_path = bdir / f"baseline_{now.strftime('%Y%m%d_%H%M%S_%f')}.json"
    out_path.write_text(json.dumps(baseline, indent=2), encoding="utf-8")
    return {**baseline, "baseline_path": str(out_path)}


def load_baseline(path: str | pathlib.Path) -> dict[str, Any]:
    """Load a saved baseline JSON file."""
    p = pathlib.Path(path)
    if not p.is_file():
        raise ValueError(f"Baseline file not found: {p}")
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "sockets" not in data:
        raise ValueError(f"Invalid baseline file format: {p}")
    return {**data, "baseline_path": str(p)}


def list_baselines(data_dir: pathlib.Path | None = None) -> list[dict[str, Any]]:
    """List saved baselines sorted newest-first."""
    bdir = _baselines_dir(data_dir)
    if not bdir.is_dir():
        return []
    found: list[dict[str, Any]] = []
    for p in bdir.glob("baseline_*.json"):
        try:
            found.append(load_baseline(p))
        except (ValueError, OSError, json.JSONDecodeError):
            continue
    found.sort(key=lambda item: item.get("timestamp", ""), reverse=True)
    return found


def _summarize_by_port(sockets: list[dict[str, Any]]) -> dict[tuple[str, int], dict[str, Any]]:
    grouped: dict[tuple[str, int], dict[str, Any]] = {}
    for s in sockets:
        key = (s.get("proto", "tcp"), int(s.get("port") or 0))
        entry = grouped.setdefault(
            key,
            {
                "proto": key[0],
                "port": key[1],
                "scopes": set(),
                "exposures": set(),
                "processes": set(),
                "worst_exposure": "local-only",
                "risk_label": s.get("risk_label"),
            },
        )
        entry["scopes"].add(s.get("scope", ""))
        exp = s.get("exposure", "unknown-fw")
        entry["exposures"].add(exp)
        if _EXPOSURE_RANK.get(exp, 0) >= _EXPOSURE_RANK.get(entry["worst_exposure"], 0):
            entry["worst_exposure"] = exp
        if s.get("process"):
            entry["processes"].add(s["process"])
    return grouped


def diff_baselines(
    baseline: dict[str, Any],
    current_sockets: list[dict[str, Any]],
    current_firewall: dict[str, Any],
) -> dict[str, Any]:
    """Compare baseline snapshot against current sockets and firewall state."""
    base_map = _summarize_by_port(baseline.get("sockets") or [])
    curr_map = _summarize_by_port(current_sockets)

    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    exposure_changed: list[dict[str, Any]] = []
    process_changed: list[dict[str, Any]] = []

    for key in sorted(curr_map.keys() - base_map.keys()):
        c = curr_map[key]
        added.append(
            {
                "proto": key[0],
                "port": key[1],
                "exposure": c["worst_exposure"],
                "scopes": sorted(c["scopes"]),
                "processes": sorted(c["processes"]),
                "risk_label": c["risk_label"],
            }
        )

    for key in sorted(base_map.keys() - curr_map.keys()):
        b = base_map[key]
        removed.append(
            {
                "proto": key[0],
                "port": key[1],
                "exposure": b["worst_exposure"],
                "scopes": sorted(b["scopes"]),
                "processes": sorted(b["processes"]),
            }
        )

    for key in sorted(base_map.keys() & curr_map.keys()):
        b = base_map[key]
        c = curr_map[key]
        if b["worst_exposure"] != c["worst_exposure"] or b["scopes"] != c["scopes"]:
            escalated = _EXPOSURE_RANK.get(c["worst_exposure"], 0) > _EXPOSURE_RANK.get(b["worst_exposure"], 0)
            exposure_changed.append(
                {
                    "proto": key[0],
                    "port": key[1],
                    "before_exposure": b["worst_exposure"],
                    "after_exposure": c["worst_exposure"],
                    "before_scopes": sorted(b["scopes"]),
                    "after_scopes": sorted(c["scopes"]),
                    "escalated": escalated,
                    "processes": sorted(c["processes"]),
                }
            )
        if b["processes"] and c["processes"] and b["processes"] != c["processes"]:
            process_changed.append(
                {
                    "proto": key[0],
                    "port": key[1],
                    "before_processes": sorted(b["processes"]),
                    "after_processes": sorted(c["processes"]),
                }
            )

    base_fw = baseline.get("firewall") or {}
    curr_fw = {
        "backend": current_firewall.get("backend"),
        "status": current_firewall.get("status"),
        "default_incoming": current_firewall.get("default_incoming"),
    }
    fw_changes: list[str] = []
    for field in ("backend", "status", "default_incoming"):
        if base_fw.get(field) != curr_fw.get(field):
            fw_changes.append(f"{field}: {base_fw.get(field)} -> {curr_fw.get(field)}")

    return {
        "baseline_timestamp": baseline.get("timestamp"),
        "baseline_label": baseline.get("label", ""),
        "baseline_path": baseline.get("baseline_path"),
        "added": added,
        "removed": removed,
        "exposure_changed": exposure_changed,
        "process_changed": process_changed,
        "firewall_changed": bool(fw_changes),
        "firewall_changes": fw_changes,
    }
