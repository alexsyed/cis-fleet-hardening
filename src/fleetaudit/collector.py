#!/usr/bin/env python3
"""Host fact collector. Standard library only: it ships to hosts as a single file via Ansible.

Targets Python 3.9+ (RHEL 9 system Python). Run as root. Every probe is isolated: a probe that fails records an error and the snapshot is still
written, so a broken host shows up as "could not verify" rather than as missing from the fleet.
Parsers are pure functions over command output so they can be tested without the commands.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import os
import platform
import re
import socket
import stat
import subprocess
import sys

SCHEMA = 1
SYSCTL_KEYS = [
    "net.ipv4.ip_forward",
    "net.ipv4.conf.all.accept_redirects",
    "net.ipv4.conf.default.accept_redirects",
    "net.ipv4.conf.all.send_redirects",
    "net.ipv4.conf.all.log_martians",
    "net.ipv4.tcp_syncookies",
    "net.ipv6.conf.all.accept_redirects",
    "kernel.randomize_va_space",
    "kernel.dmesg_restrict",
    "fs.suid_dumpable",
]
LOGIN_DEFS_KEYS = ["PASS_MAX_DAYS", "PASS_MIN_DAYS", "PASS_WARN_AGE", "UMASK", "ENCRYPT_METHOD"]
WATCHED_FILES = ["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/ssh/sshd_config", "/etc/sudoers"]
SERVICES = ["auditd", "chrony", "chronyd", "unattended-upgrades", "apt-daily-upgrade.timer", "dnf-automatic.timer", "restic-backup.timer"]


# ---------- parsers ----------


def parse_os_release(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"')
    family = "debian" if "debian" in (out.get("ID_LIKE", "") + " " + out.get("ID", "")) else "rhel"
    return {"id": out.get("ID"), "version": out.get("VERSION_ID"), "pretty": out.get("PRETTY_NAME"), "family": family}


def parse_sshd_t(text: str) -> dict:
    """`sshd -T` prints the effective configuration, one lowercase keyword per line."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            k, v = parts[0].lower(), parts[1].strip()
            out[k] = f"{out[k]} {v}" if k in out and k in ("hostkey", "subsystem", "acceptenv") else v
    return out


def parse_kv(text: str, keys: list[str]) -> dict:
    out = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[0] in keys:
            out[parts[0]] = parts[1].strip()
    return out


def parse_passwd(text: str) -> list[dict]:
    users = []
    for line in text.splitlines():
        f = line.split(":")
        if len(f) >= 7:
            users.append({"name": f[0], "uid": int(f[2]), "gid": int(f[3]), "home": f[5], "shell": f[6]})
    return users


def parse_group(text: str) -> dict[str, list[str]]:
    out = {}
    for line in text.splitlines():
        f = line.split(":")
        if len(f) >= 4:
            out[f[0]] = [m for m in f[3].split(",") if m]
    return out


def parse_shadow(text: str) -> dict[str, dict]:
    """Never copies hashes: only whether one is set, empty or locked, plus ageing fields."""
    out = {}
    for line in text.splitlines():
        f = line.split(":")
        if len(f) < 8:
            continue
        h = f[1]
        state = "empty" if h == "" else "locked" if h.startswith(("!", "*")) else "set"
        out[f[0]] = {"password": state, "last_change_days": _int(f[2]), "max_days": _int(f[4]), "inactive_days": _int(f[6])}
    return out


def parse_lastlog(text: str) -> dict[str, str | None]:
    """`lastlog`: user, port, from, then a date like 'Mon Dec  1 09:14:02 +0000 2026' (or '**Never logged in**')."""
    out: dict[str, str | None] = {}
    for line in text.splitlines()[1:]:
        tokens = line.split()
        if not tokens:
            continue
        if "**Never logged in**" in line:
            out[tokens[0]] = None
            continue
        try:
            out[tokens[0]] = dt.datetime.strptime(" ".join(tokens[-6:]), "%a %b %d %H:%M:%S %z %Y").isoformat()
        except ValueError:
            out[tokens[0]] = None
    return out


def parse_sudoers(text: str) -> list[str]:
    lines = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or (line.startswith("#") and not line.startswith(("#include", "#includedir"))):
            continue
        lines.append(line)
    return lines


def key_fingerprint(line: str) -> dict | None:
    """OpenSSH SHA256 fingerprint of an authorized_keys line, as `ssh-keygen -lf` prints it."""
    m = re.search(r"(ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp\d+|sk-[\w@.-]+)\s+([A-Za-z0-9+/=]+)(?:\s+(.*))?$", line.strip())
    if not m:
        return None
    try:
        blob = base64.b64decode(m[2], validate=True)
    except ValueError:
        return None
    fp = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return {"type": m[1], "fingerprint": f"SHA256:{fp}", "comment": (m[3] or "").strip()}


def parse_apt_simulate(text: str) -> list[dict]:
    """`apt-get -s upgrade`: 'Inst pkg [old] (new Origin:release/suite-security [arch])'."""
    out = []
    for line in text.splitlines():
        m = re.match(r"^Inst (\S+)(?: \[([^\]]+)\])? \((\S+) (.+?)\)", line)
        if m:
            out.append({"package": m[1], "installed": m[2], "available": m[3], "security": "-security" in m[4], "severity": None, "advisory": None})
    return out


def parse_dnf_updateinfo(text: str) -> list[dict]:
    """`dnf -q updateinfo list --security`: 'RHSA-2024:1234 Important/Sec. openssl-1:3.0.7-27.el9.x86_64'."""
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 3 and "/Sec." in parts[1]:
            sev = parts[1].split("/")[0].lower()
            out.append(
                {"package": _nevra_name(parts[2]), "installed": None, "available": parts[2], "security": True, "severity": sev, "advisory": parts[0]}
            )
    return out


def parse_auditctl(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip() and line.strip() != "No rules"]


def _nevra_name(nevra: str) -> str:
    m = re.match(r"^(.+?)-(?:\d+:)?[^-]+-[^-]+$", nevra)
    return m[1] if m else nevra


def _int(s: str) -> int | None:
    try:
        return int(s)
    except (TypeError, ValueError):
        return None


# ---------- probes ----------


def _run(cmd: list[str], timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env={**os.environ, "LC_ALL": "C"})


def _read(path: str) -> str:
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def _file_meta(path: str) -> dict | None:
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return None
    return {"mode": oct(stat.S_IMODE(st.st_mode)), "uid": st.st_uid, "gid": st.st_gid}


def _sysctl(key: str) -> str | None:
    try:
        return _read("/proc/sys/" + key.replace(".", "/")).strip()
    except OSError:
        return None


def _authorized_keys(users: list[dict]) -> dict[str, list[dict]]:
    out = {}
    for u in users:
        path = os.path.join(u["home"], ".ssh", "authorized_keys")
        try:
            keys = [k for k in map(key_fingerprint, _read(path).splitlines()) if k]
        except OSError:
            continue
        if keys:
            out[u["name"]] = keys
    return out


def _services() -> dict[str, dict]:
    out = {}
    for s in SERVICES:
        enabled = _run(["systemctl", "is-enabled", s]).stdout.strip()
        if enabled in ("", "not-found") or "No such file" in enabled:
            continue
        out[s] = {"enabled": enabled, "active": _run(["systemctl", "is-active", s]).stdout.strip()}
    return out


def _updates(family: str) -> dict:
    if family == "debian":
        r = _run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"], timeout=300)
        pending = parse_apt_simulate(r.stdout)
        reboot = os.path.exists("/var/run/reboot-required")
    else:
        r = _run(["dnf", "-q", "updateinfo", "list", "--security"], timeout=300)
        pending = parse_dnf_updateinfo(r.stdout)
        reboot = _run(["needs-restarting", "-r"]).returncode == 1
    return {"pending": pending, "reboot_required": reboot}


def _json_file(path: str) -> dict | None:
    try:
        return json.loads(_read(path))
    except (OSError, ValueError):
        return None


def collect(group: str | None = None) -> dict:
    snap: dict = {
        "schema": SCHEMA,
        "host": socket.getfqdn(),
        "group": group,
        "collected_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "errors": {},
    }

    def probe(name, fn):
        try:
            snap[name] = fn()
        except Exception as e:  # noqa: BLE001 - a failed probe must never lose the snapshot
            snap[name] = None
            snap["errors"][name] = f"{type(e).__name__}: {e}"

    probe("os", lambda: {**parse_os_release(_read("/etc/os-release")), "kernel": platform.release()})
    family = (snap.get("os") or {}).get("family", "debian")
    probe("sshd", lambda: parse_sshd_t(_run(["sshd", "-T"]).stdout))
    probe("sysctl", lambda: {k: _sysctl(k) for k in SYSCTL_KEYS})
    probe("login_defs", lambda: parse_kv(_read("/etc/login.defs"), LOGIN_DEFS_KEYS))
    probe("users", lambda: parse_passwd(_read("/etc/passwd")))
    probe("groups", lambda: parse_group(_read("/etc/group")))
    probe("shadow", lambda: parse_shadow(_read("/etc/shadow")))
    probe("lastlog", lambda: parse_lastlog(_run(["lastlog"]).stdout))
    probe("sudoers", lambda: parse_sudoers("\n".join(_read(p) for p in ["/etc/sudoers", *_sudoers_d()])))
    probe("authorized_keys", lambda: _authorized_keys(snap.get("users") or []))
    probe("audit_rules", lambda: parse_auditctl(_run(["auditctl", "-l"]).stdout))
    probe("services", _services)
    probe("files", lambda: {p: _file_meta(p) for p in WATCHED_FILES})
    probe("updates", lambda: _updates(family))
    probe(
        "backup", lambda: {"status": _json_file("/var/lib/fleet/backup-status.json"), "restore_test": _json_file("/var/lib/fleet/restore-test.json")}
    )
    return snap


def _sudoers_d() -> list[str]:
    d = "/etc/sudoers.d"
    return [os.path.join(d, f) for f in sorted(os.listdir(d)) if not f.startswith(".") and "~" not in f] if os.path.isdir(d) else []


if __name__ == "__main__":
    group = sys.argv[1] if len(sys.argv) > 1 else None
    json.dump(collect(group), sys.stdout, indent=1, sort_keys=True)
    sys.stdout.write("\n")
