"""CIS-aligned configuration checks over one host snapshot.

Each check returns ``pass``, ``fail``, ``error`` (the probe it needs failed, so the control could
not be verified) or ``na``. Ids are this repository's; titles follow the CIS Benchmark wording for
Ubuntu and RHEL. ``tag`` is the Ansible tag that remediates the check.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from fnmatch import fnmatchcase

Result = tuple[str, str]


@dataclass(frozen=True)
class Check:
    id: str
    title: str
    section: str
    severity: str
    tag: str
    needs: tuple[str, ...]
    fn: Callable[[dict, dict], Result]


REGISTRY: list[Check] = []


def check(id: str, title: str, section: str, severity: str, tag: str, needs: tuple[str, ...]):
    def wrap(fn):
        REGISTRY.append(Check(id, title, section, severity, tag, needs, fn))
        return fn

    return wrap


def _ok(cond: bool, evidence: str) -> Result:
    return ("pass" if cond else "fail", evidence)


def _int(v, default=None):
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


# ---------- SSH ----------


@check("SSH-001", "SSH root login is disabled", "ssh", "high", "ssh", ("sshd",))
def ssh_root(s, p):
    v = s["sshd"].get("permitrootlogin")
    return _ok(v == "no", f"permitrootlogin {v}")


@check("SSH-002", "SSH password authentication is disabled", "ssh", "high", "ssh", ("sshd",))
def ssh_password(s, p):
    v = s["sshd"].get("passwordauthentication")
    return _ok(v == "no", f"passwordauthentication {v}")


@check("SSH-003", "SSH MaxAuthTries is 4 or less", "ssh", "medium", "ssh", ("sshd",))
def ssh_tries(s, p):
    v = _int(s["sshd"].get("maxauthtries"), 99)
    return _ok(v <= p["ssh"]["max_auth_tries"], f"maxauthtries {v}")


@check("SSH-004", "Only strong SSH ciphers, MACs and key exchange algorithms are offered", "ssh", "high", "ssh", ("sshd",))
def ssh_crypto(s, p):
    weak = []
    for key, bad in (("ciphers", "weak_ciphers"), ("macs", "weak_macs"), ("kexalgorithms", "weak_kex")):
        offered = (s["sshd"].get(key) or "").split(",")
        weak += [f"{key}:{a}" for a in offered if a in p["ssh"][bad]]
    return _ok(not weak, "weak: " + ", ".join(weak) if weak else "no weak algorithms offered")


@check("SSH-005", "SSH idle sessions time out", "ssh", "medium", "ssh", ("sshd",))
def ssh_idle(s, p):
    i, c = _int(s["sshd"].get("clientaliveinterval"), 0), _int(s["sshd"].get("clientalivecountmax"), 99)
    return _ok(
        0 < i <= p["ssh"]["client_alive_interval_max"] and c <= p["ssh"]["client_alive_count_max"],
        f"clientaliveinterval {i}, clientalivecountmax {c}",
    )


@check("SSH-006", "SSH X11 forwarding is disabled", "ssh", "low", "ssh", ("sshd",))
def ssh_x11(s, p):
    v = s["sshd"].get("x11forwarding")
    return _ok(v == "no", f"x11forwarding {v}")


@check("SSH-007", "SSH logs at INFO or VERBOSE", "ssh", "low", "ssh", ("sshd",))
def ssh_loglevel(s, p):
    v = (s["sshd"].get("loglevel") or "").upper()
    return _ok(v in ("INFO", "VERBOSE"), f"loglevel {v}")


@check("SSH-008", "sshd_config is owned by root and not readable by others", "ssh", "medium", "ssh", ("files",))
def ssh_perms(s, p):
    m = s["files"].get("/etc/ssh/sshd_config")
    if not m:
        return "error", "sshd_config not found"
    return _ok(m["uid"] == 0 and int(m["mode"], 8) & 0o077 == 0, f"mode {m['mode']} uid {m['uid']}")


# ---------- kernel / network ----------


def _sysctl(key: str, want: str, id: str, title: str, severity: str = "medium"):
    @check(id, title, "network" if key.startswith("net.") else "kernel", severity, "sysctl", ("sysctl",))
    def fn(s, p):
        v = s["sysctl"].get(key)
        if v is None:
            return "na", f"{key} not present"
        return _ok(v == want, f"{key} = {v}")

    return fn


_sysctl("net.ipv4.conf.all.accept_redirects", "0", "NET-002", "ICMP redirects are not accepted")
_sysctl("net.ipv4.conf.all.send_redirects", "0", "NET-003", "ICMP redirects are not sent")
_sysctl("net.ipv4.tcp_syncookies", "1", "NET-004", "TCP SYN cookies are enabled")
_sysctl("net.ipv4.conf.all.log_martians", "1", "NET-005", "Suspicious packets are logged", "low")
_sysctl("kernel.randomize_va_space", "2", "KRN-001", "Address space layout randomisation is fully enabled", "high")
_sysctl("fs.suid_dumpable", "0", "KRN-002", "Core dumps of setuid programs are disabled")


@check("NET-001", "IP forwarding is disabled (non-routers)", "network", "medium", "sysctl", ("sysctl",))
def ip_forward(s, p):
    if any(fnmatchcase(s["host"], g) for g in p.get("routers", [])):
        return "na", "host is a router"
    v = s["sysctl"].get("net.ipv4.ip_forward")
    return _ok(v == "0", f"net.ipv4.ip_forward = {v}")


# ---------- audit / time / updates ----------


def _active(s, *names) -> str | None:
    for n in names:
        svc = (s.get("services") or {}).get(n)
        if svc and svc["active"] == "active" and svc["enabled"] in ("enabled", "static"):
            return n
    return None


@check("AUD-001", "auditd is enabled and running", "audit", "high", "auditd", ("services",))
def auditd_running(s, p):
    return _ok(_active(s, "auditd") is not None, f"auditd {(s['services'].get('auditd') or {}).get('active', 'not installed')}")


@check("AUD-002", "Audit rules watch identity, sudoers, time and login changes", "audit", "high", "auditd", ("audit_rules",))
def audit_rules(s, p):
    rules = " ".join(s["audit_rules"])
    want = {
        "identity": ["/etc/passwd", "/etc/shadow", "/etc/group"],
        "sudoers": ["/etc/sudoers"],
        "time-change": ["time-change"],
        "logins": ["/var/log/lastlog"],
    }
    missing = [k for k, needles in want.items() if not all(n in rules for n in needles)]
    return _ok(not missing, "missing: " + ", ".join(missing) if missing else f"{len(s['audit_rules'])} rules loaded")


@check("TIM-001", "Time synchronisation is running", "services", "medium", "time", ("services",))
def time_sync(s, p):
    n = _active(s, "chrony", "chronyd")
    return _ok(n is not None, f"{n or 'chrony'} {'active' if n else 'not active'}")


@check("PAT-001", "Automatic security updates are enabled", "patching", "high", "patching", ("services", "os"))
def auto_updates(s, p):
    names = ("unattended-upgrades", "apt-daily-upgrade.timer") if s["os"]["family"] == "debian" else ("dnf-automatic.timer",)
    n = _active(s, *names)
    return _ok(n is not None, f"{n or names[0]} {'active' if n else 'not active'}")


# ---------- accounts ----------


@check("ACC-001", "root is the only UID 0 account", "accounts", "high", "accounts", ("users",))
def uid0(s, p):
    others = [u["name"] for u in s["users"] if u["uid"] == 0 and u["name"] != "root"]
    return _ok(not others, "uid 0: " + ", ".join(others) if others else "only root")


@check("ACC-002", "No account has an empty password", "accounts", "high", "accounts", ("shadow",))
def empty_pw(s, p):
    empty = sorted(n for n, v in s["shadow"].items() if v["password"] == "empty")
    return _ok(not empty, "empty: " + ", ".join(empty) if empty else "none empty")


@check("ACC-003", "Passwords expire within 365 days", "accounts", "medium", "accounts", ("login_defs",))
def pass_max(s, p):
    v = _int(s["login_defs"].get("PASS_MAX_DAYS"), 99999)
    return _ok(v <= p["accounts"]["pass_max_days"], f"PASS_MAX_DAYS {v}")


@check("ACC-004", "/etc/shadow is not readable by others", "accounts", "high", "accounts", ("files",))
def shadow_perms(s, p):
    m = s["files"].get("/etc/shadow")
    if not m:
        return "error", "/etc/shadow not found"
    return _ok(m["uid"] == 0 and int(m["mode"], 8) & 0o007 == 0 and int(m["mode"], 8) & 0o022 == 0, f"mode {m['mode']} uid {m['uid']}")


@check("SUD-001", "sudo logs to a file and runs commands in a pty", "accounts", "medium", "sudo", ("sudoers",))
def sudo_logging(s, p):
    text = "\n".join(s["sudoers"])
    missing = [d for d in ("use_pty", "logfile") if d not in text]
    return _ok(not missing, "missing Defaults " + ", ".join(missing) if missing else "use_pty and logfile set")


@check("SUD-002", "No passwordless sudo outside approved automation", "accounts", "high", "sudo", ("sudoers",))
def sudo_nopasswd(s, p):
    bad = [line for line in s["sudoers"] if "NOPASSWD" in line and not line.startswith(("deploy ", "%ansible "))]
    return _ok(not bad, "; ".join(bad) if bad else "no unapproved NOPASSWD grants")


def run(snapshot: dict, settings: dict) -> list[dict]:
    out = []
    for c in REGISTRY:
        broken = [n for n in c.needs if snapshot.get(n) is None]
        if broken:
            err = "; ".join(f"{n}: {snapshot.get('errors', {}).get(n, 'not collected')}" for n in broken)
            status, evidence = "error", f"could not verify ({err})"
        else:
            status, evidence = c.fn(snapshot, settings)
        out.append(
            {"check": c.id, "title": c.title, "section": c.section, "severity": c.severity, "tag": c.tag, "status": status, "evidence": evidence}
        )
    return out
