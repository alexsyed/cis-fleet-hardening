"""Access review: accounts, sudo rights and SSH keys reconciled against the HR roster and key registry."""

from __future__ import annotations

import datetime as dt
import re

from fleetaudit.policy import Policy

LOGIN_SHELLS = re.compile(r"/(ba|z|k|c|tc|da|fi)?sh$")
SERVICE_ACCOUNTS = {"root", "deploy", "ansible"}


def _sudo_users(sudoers: list[str], groups: dict[str, list[str]]) -> dict[str, str]:
    """User -> the sudoers line that grants them sudo (direct or via %group)."""
    out = {}
    for line in sudoers:
        if line.startswith(("Defaults", "#", "@", "Cmnd_Alias", "User_Alias", "Host_Alias", "Runas_Alias")):
            continue
        who = line.split()[0]
        if who.startswith("%"):
            for u in groups.get(who[1:], []):
                out.setdefault(u, line)
        else:
            out.setdefault(who, line)
    return out


def review(snap: dict, policy: Policy, now: dt.datetime) -> list[dict]:
    findings = []
    users = {u["name"]: u for u in snap.get("users") or []}
    humans = {n: u for n, u in users.items() if u["uid"] >= 1000 and LOGIN_SHELLS.search(u["shell"]) and n not in SERVICE_ACCOUNTS}
    shadow = snap.get("shadow") or {}
    keys = snap.get("authorized_keys") or {}
    groups = snap.get("groups") or {}
    sudo = _sudo_users(snap.get("sudoers") or [], groups)
    stale_days = policy.settings["accounts"]["stale_login_days"]
    sudo_groups = set(policy.settings["accounts"]["sudo_groups"])

    def add(kind: str, user: str, severity: str, detail: str):
        findings.append({"kind": kind, "user": user, "severity": severity, "detail": detail})

    for name, u in sorted(humans.items()):
        person = policy.roster.get(name)
        locked = (shadow.get(name) or {}).get("password") == "locked" and name not in keys
        if person is None:
            add("unknown_account", name, "medium", f"uid {u['uid']} with login shell {u['shell']} is not in the HR roster")
        elif person["status"] != "active" and not locked:
            add(
                "leaver_active",
                name,
                "critical",
                f"{person['status']} in HR roster but account is usable" + (f" ({len(keys.get(name, []))} SSH keys)" if keys.get(name) else ""),
            )
        last = (snap.get("lastlog") or {}).get(name)
        if last and person and person["status"] == "active":
            age = (now - dt.datetime.fromisoformat(last)).days
            if age > stale_days:
                add("stale_account", name, "low", f"last login {age} days ago (limit {stale_days})")
    for name, line in sorted(sudo.items()):
        if name in SERVICE_ACCOUNTS:
            continue
        person = policy.roster.get(name)
        if person is None or person["status"] != "active" or not person["privileged"] or person["team"] not in sudo_groups:
            why = (
                "not in the HR roster"
                if person is None
                else f"roster: status={person['status']}, privileged={person['privileged']}, team={person['team']}"
            )
            add("unapproved_sudo", name, "high", f"sudo via '{line}' but {why}")
    for name, ks in sorted(keys.items()):
        approved = set(policy.approved_keys.get(name, []))
        for k in ks:
            if k["fingerprint"] not in approved:
                add("unapproved_key", name, "high", f"{k['type']} {k['fingerprint']} ({k['comment'] or 'no comment'}) not in the key registry")
    return findings
