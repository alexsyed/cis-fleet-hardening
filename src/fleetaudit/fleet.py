"""Fleet audit: runs every review over the latest snapshot per host and rolls the results up.

The report answers, per host and fleet-wide: which controls fail, which hosts stopped reporting,
which failures are new since the last run, which are covered by a live exception, and which
Ansible run fixes them.
"""

from __future__ import annotations

import datetime as dt
import json
from collections import defaultdict
from pathlib import Path

from fleetaudit import access, backups, checks, patching
from fleetaudit.policy import Policy

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def load_snapshots(directory: str | Path) -> list[dict]:
    """Latest snapshot per host from a directory of collector JSON files."""
    latest: dict[str, dict] = {}
    for p in sorted(Path(directory).glob("*.json")):
        snap = json.loads(p.read_text())
        if snap.get("schema") != 1 or "host" not in snap:
            raise ValueError(f"{p.name}: not a collector snapshot")
        cur = latest.get(snap["host"])
        if cur is None or snap["collected_at"] > cur["collected_at"]:
            latest[snap["host"]] = snap
    return [latest[h] for h in sorted(latest)]


def audit(snapshots: list[dict], policy: Policy, now: dt.datetime, state: dict | None = None, previous: dict | None = None) -> tuple[dict, dict]:
    """Returns (report, new_state). `state` carries first-seen times for pending patches between runs."""
    state = state or {}
    first_seen = state.get("first_seen", {})
    new_seen: dict[str, str] = {}
    max_age = dt.timedelta(hours=policy.settings["snapshot_max_age_hours"])
    hosts, expired, used = {}, [], set()
    for snap in snapshots:
        h = snap["host"]
        collected = dt.datetime.fromisoformat(snap["collected_at"])
        results = checks.run(snap, policy.settings)
        for r in results:
            if r["status"] != "fail":
                continue
            for e in policy.exceptions:
                if e.covers(r["check"], h):
                    if now.date() > e.expires:
                        expired.append(f"{e.id} ({r['check']} on {h}) expired {e.expires}")
                    else:
                        r["status"], r["exception"] = "excepted", e.id
                        used.add(e.id)
                    break
        patch_findings, seen = patching.review(snap, policy.settings, first_seen, now)
        new_seen.update(seen)
        hosts[h] = {
            "group": snap.get("group"),
            "os": (snap.get("os") or {}).get("pretty"),
            "collected_at": snap["collected_at"],
            "stale": now - collected > max_age,
            "probe_errors": snap.get("errors", {}),
            "checks": results,
            "access": access.review(snap, policy, now),
            "patching": patch_findings,
            "backup": backups.review(snap, policy.settings, now),
        }
        c = [r for r in results if r["status"] in ("pass", "fail")]
        hosts[h]["score"] = round(sum(r["status"] == "pass" for r in c) / len(c), 3) if c else None

    report = {
        "generated_at": now.isoformat(timespec="seconds"),
        "hosts": hosts,
        "summary": _summary(hosts),
        "by_check": _by_check(hosts),
        "regressions": _regressions(hosts, previous),
        "exceptions": {"applied": sorted(used), "expired": expired, "unused": sorted(e.id for e in policy.exceptions if e.id not in used)},
        "remediation": remediation(hosts),
    }
    return report, {"first_seen": new_seen}


def _failing(host: dict) -> list[dict]:
    return [r for r in host["checks"] if r["status"] == "fail"]


def _summary(hosts: dict) -> dict:
    fresh = [h for h in hosts.values() if not h["stale"]]
    findings = defaultdict(int)
    for h in hosts.values():
        for f in h["access"]:
            findings[f"access:{f['kind']}"] += 1
        for f in h["patching"] + h["backup"]:
            findings[f["kind"]] += 1
    return {
        "hosts": len(hosts),
        "reporting": len(fresh),
        "not_reporting": sorted(n for n, h in hosts.items() if h["stale"]),
        "fully_compliant": sorted(
            n for n, h in hosts.items() if not h["stale"] and not _failing(h) and not h["access"] and not h["patching"] and not h["backup"]
        ),
        "check_pass_rate": round(
            sum(r["status"] == "pass" for h in fresh for r in h["checks"])
            / max(1, sum(r["status"] in ("pass", "fail") for h in fresh for r in h["checks"])),
            3,
        ),
        "unverifiable": sum(r["status"] == "error" for h in hosts.values() for r in h["checks"]),
        "findings": dict(sorted(findings.items())),
    }


def _by_check(hosts: dict) -> list[dict]:
    rows: dict[str, dict] = {}
    for name, h in hosts.items():
        for r in h["checks"]:
            row = rows.setdefault(
                r["check"], {"check": r["check"], "title": r["title"], "severity": r["severity"], "failing": [], "excepted": [], "error": []}
            )
            if r["status"] == "fail":
                row["failing"].append(name)
            elif r["status"] == "excepted":
                row["excepted"].append(name)
            elif r["status"] == "error":
                row["error"].append(name)
    return sorted(rows.values(), key=lambda r: (-len(r["failing"]), SEV_ORDER[r["severity"]], r["check"]))


def _regressions(hosts: dict, previous: dict | None) -> list[str]:
    """Checks failing now that passed on the previous run: configuration drift."""
    if not previous:
        return []
    out = []
    for name, h in hosts.items():
        before = {r["check"]: r["status"] for r in previous.get("hosts", {}).get(name, {}).get("checks", [])}
        out += [f"{name}: {r['check']} {r['title']}" for r in _failing(h) if before.get(r["check"]) == "pass"]
    return out


def remediation(hosts: dict) -> list[dict]:
    """One targeted Ansible run per role tag, limited to the hosts that fail its checks."""
    by_tag: dict[str, dict] = {}
    for name, h in hosts.items():
        if h["stale"]:
            continue
        for r in _failing(h):
            t = by_tag.setdefault(r["tag"], {"tag": r["tag"], "hosts": set(), "checks": set()})
            t["hosts"].add(name)
            t["checks"].add(r["check"])
    plan = []
    for t in sorted(by_tag.values(), key=lambda t: t["tag"]):
        hosts_ = sorted(t["hosts"])
        plan.append(
            {
                "tag": t["tag"],
                "checks": sorted(t["checks"]),
                "hosts": hosts_,
                "command": f"ansible-playbook -i inventories/prod site.yml --tags {t['tag']} --limit {','.join(hosts_)} --diff --check",
            }
        )
    return plan
