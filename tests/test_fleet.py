import copy
import datetime as dt
import json

from conftest import NOW, ROOT, SNAPS, by_host

from fleetaudit import cli, fleet
from fleetaudit.policy import Exception_


def test_fleet_rollup(snapshots, policy, state):
    rep, new_state = fleet.audit(snapshots, policy, NOW, state)
    s = rep["summary"]
    assert s["hosts"] == 5 and s["not_reporting"] == ["bastion-01.prod.internal"]
    assert s["fully_compliant"] == ["k8s-node-07.prod.internal", "web-01.prod.internal"]
    assert rep["hosts"]["web-01.prod.internal"]["score"] == 1.0
    assert rep["exceptions"]["applied"] == ["EXC-031"]
    assert rep["by_check"][0]["failing"] == ["web-02.prod.internal"]
    assert "web-02.prod.internal|openssl|3.0.2-0ubuntu1.18" in new_state["first_seen"]


def test_remediation_targets_only_failing_fresh_hosts(snapshots, policy):
    rep, _ = fleet.audit(snapshots, policy, NOW)
    plan = {p["tag"]: p for p in rep["remediation"]}
    assert set(plan) == {"ssh", "auditd", "sudo"}
    assert plan["ssh"]["hosts"] == ["web-02.prod.internal"]
    assert "--tags ssh --limit web-02.prod.internal --diff --check" in plan["ssh"]["command"]
    assert all("bastion" not in h for p in rep["remediation"] for h in p["hosts"]), "stale hosts are re-collected first"


def test_regressions_against_previous_run(snapshots, policy):
    healthy = copy.deepcopy(snapshots)
    w2 = by_host(healthy, "web-02")
    w2["sshd"] = copy.deepcopy(by_host(healthy, "web-01")["sshd"])
    previous, _ = fleet.audit(healthy, policy, NOW)
    rep, _ = fleet.audit(snapshots, policy, NOW, previous=previous)
    assert sorted(r.split(": ")[1].split()[0] for r in rep["regressions"]) == ["SSH-001", "SSH-002", "SSH-004"]


def test_expired_exception_stops_applying(snapshots, policy):
    p = copy.deepcopy(policy)
    p.exceptions = [Exception_("EXC-1", "NET-001", "k8s-node-*", "cni", "platform", "OPS-1", dt.date(2026, 12, 1))]
    rep, _ = fleet.audit(snapshots, p, NOW)
    assert rep["exceptions"]["expired"] and "k8s-node-07.prod.internal" in next(r for r in rep["by_check"] if r["check"] == "NET-001")["failing"]


def test_latest_snapshot_per_host_wins(tmp_path):
    old = json.loads((SNAPS / "web-01.json").read_text())
    new = copy.deepcopy(old)
    new["collected_at"] = "2026-12-15T09:00:00+00:00"
    new["sshd"]["permitrootlogin"] = "yes"
    (tmp_path / "a.json").write_text(json.dumps(old))
    (tmp_path / "b.json").write_text(json.dumps(new))
    [snap] = fleet.load_snapshots(tmp_path)
    assert snap["sshd"]["permitrootlogin"] == "yes"


def test_cli(tmp_path, capsys):
    state = tmp_path / "state.json"
    state.write_text((ROOT / "tests" / "fixtures" / "state.json").read_text())
    code = cli.main(["audit", str(SNAPS), "--policy", str(ROOT / "policy"), "--state", str(state), "--now", NOW.isoformat()])
    out = capsys.readouterr().out
    assert code == 1 and "dev.patel" in out and "openssl pending 41d (SLA 30d)" in out
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "web-01.json").write_text((SNAPS / "web-01.json").read_text())
    assert cli.main(["audit", str(clean), "--policy", str(ROOT / "policy"), "--now", NOW.isoformat(), "--format", "json"]) == 0


def test_api(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from fleetaudit import api

    monkeypatch.setenv("FLEET_SNAPSHOTS", str(tmp_path / "snaps"))
    monkeypatch.setenv("FLEET_POLICY", str(ROOT / "policy"))
    monkeypatch.setenv("FLEET_STATE", str(tmp_path / "state.json"))
    c = TestClient(api.app)
    for name in ("web-01", "web-02"):
        snap = json.loads((SNAPS / f"{name}.json").read_text())
        snap["collected_at"] = dt.datetime.now(dt.UTC).isoformat(timespec="seconds")
        assert c.post("/snapshots", json=snap).status_code == 201
    assert c.post("/snapshots", json={"schema": 1, "host": "../../etc", "collected_at": "x"}).status_code == 422
    r = c.get("/report").json()
    assert r["summary"]["reporting"] == 2
    assert c.get("/hosts/web-02.prod.internal").json()["score"] < 1
    assert c.get("/hosts/nope").status_code == 404
    assert {p["tag"] for p in c.get("/remediation").json()} == {"ssh", "auditd", "sudo"}
