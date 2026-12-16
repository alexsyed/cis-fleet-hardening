"""Security patch SLAs. Age is measured from when the fleet first saw each pending update."""

from __future__ import annotations

import datetime as dt


def key(host: str, u: dict) -> str:
    return f"{host}|{u['package']}|{u['available']}"


def review(snap: dict, settings: dict, first_seen: dict[str, str], now: dt.datetime) -> tuple[list[dict], dict[str, str]]:
    """Findings for updates past SLA, plus the updated first-seen map for this host."""
    sla = settings["patching"]["sla_days"]
    updates = snap.get("updates") or {}
    seen = {}
    findings = []
    collected = dt.datetime.fromisoformat(snap["collected_at"])
    for u in updates.get("pending", []):
        if not u.get("security"):
            continue
        k = key(snap["host"], u)
        seen[k] = first_seen.get(k, collected.isoformat())
        age = (now - dt.datetime.fromisoformat(seen[k])).days
        sev = u.get("severity") or "unknown"
        limit = sla.get(sev, sla["unknown"])
        if age > limit:
            findings.append(
                {
                    "kind": "patch_sla",
                    "package": u["package"],
                    "available": u["available"],
                    "severity": sev,
                    "advisory": u.get("advisory"),
                    "age_days": age,
                    "sla_days": limit,
                }
            )
    if updates.get("reboot_required"):
        rk = f"{snap['host']}|reboot"
        seen[rk] = first_seen.get(rk, collected.isoformat())
        age = (now - dt.datetime.fromisoformat(seen[rk])).days
        if age > settings["patching"]["reboot_pending_max_days"]:
            findings.append({"kind": "reboot_pending", "age_days": age, "sla_days": settings["patching"]["reboot_pending_max_days"]})
    return findings, seen
