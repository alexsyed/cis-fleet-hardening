from conftest import by_host

from fleetaudit import checks


def statuses(snap, policy):
    return {r["check"]: r["status"] for r in checks.run(snap, policy.settings)}


def test_hardened_host_passes_every_check(snapshots, policy):
    s = statuses(by_host(snapshots, "web-01"), policy)
    assert set(s.values()) == {"pass"}, {k: v for k, v in s.items() if v != "pass"}
    assert len(s) == len(checks.REGISTRY) >= 24


def test_drifted_host(snapshots, policy):
    s = statuses(by_host(snapshots, "web-02"), policy)
    failing = {k for k, v in s.items() if v == "fail"}
    assert failing == {"SSH-001", "SSH-002", "SSH-004", "AUD-001", "SUD-002"}


def test_rhel_host_uses_dnf_automatic(snapshots, policy):
    snap = by_host(snapshots, "db-01")
    assert statuses(snap, policy)["PAT-001"] == "pass"
    del snap["services"]["dnf-automatic.timer"]
    assert statuses(snap, policy)["PAT-001"] == "fail"


def test_failed_probe_is_unverifiable_not_passing(snapshots, policy):
    s = statuses(by_host(snapshots, "bastion-01"), policy)
    ssh = {k: v for k, v in s.items() if k.startswith("SSH-") and k != "SSH-008"}
    assert set(ssh.values()) == {"error"}
    r = next(r for r in checks.run(by_host(snapshots, "bastion-01"), policy.settings) if r["check"] == "SSH-001")
    assert "FileNotFoundError" in r["evidence"]


def test_routers_are_exempt_from_ip_forward(snapshots, policy):
    snap = by_host(snapshots, "web-01")
    snap["sysctl"]["net.ipv4.ip_forward"] = "1"
    assert statuses(snap, policy)["NET-001"] == "fail"
    snap["host"] = "nat-01.prod.internal"
    assert statuses(snap, policy)["NET-001"] == "na"


def test_permissions_and_accounts(snapshots, policy):
    snap = by_host(snapshots, "web-01")
    snap["files"]["/etc/shadow"]["mode"] = "0o644"
    snap["users"].append({"name": "toor", "uid": 0, "gid": 0, "home": "/root", "shell": "/bin/bash"})
    snap["shadow"]["ben.osei"]["password"] = "empty"
    snap["login_defs"]["PASS_MAX_DAYS"] = "99999"
    s = statuses(snap, policy)
    assert s["ACC-001"] == s["ACC-002"] == s["ACC-003"] == s["ACC-004"] == "fail"


def test_audit_rule_coverage(snapshots, policy):
    snap = by_host(snapshots, "web-01")
    snap["audit_rules"] = [r for r in snap["audit_rules"] if "time-change" not in r]
    r = next(r for r in checks.run(snap, policy.settings) if r["check"] == "AUD-002")
    assert r["status"] == "fail" and "time-change" in r["evidence"]
