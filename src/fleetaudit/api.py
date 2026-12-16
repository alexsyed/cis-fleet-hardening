"""Fleet audit service: hosts (or the Ansible collect play) POST snapshots; auditors read reports."""

from __future__ import annotations

import datetime as dt
import json
import os
import re
from pathlib import Path

from fastapi import FastAPI, HTTPException

from fleetaudit import fleet
from fleetaudit.policy import Policy

app = FastAPI(title="cis-fleet-hardening")
SAFE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")


def snapshot_dir() -> Path:
    d = Path(os.environ.get("FLEET_SNAPSHOTS", "snapshots"))
    d.mkdir(parents=True, exist_ok=True)
    return d


def _report() -> dict:
    policy = Policy.load(os.environ.get("FLEET_POLICY", "policy"))
    state_path = Path(os.environ.get("FLEET_STATE", "fleet-state.json"))
    state = json.loads(state_path.read_text()) if state_path.exists() else {}
    report, new_state = fleet.audit(fleet.load_snapshots(snapshot_dir()), policy, dt.datetime.now(dt.UTC), state)
    state_path.write_text(json.dumps(new_state, indent=1, sort_keys=True))
    return report


@app.post("/snapshots", status_code=201)
def put_snapshot(snap: dict):
    host = snap.get("host", "")
    if snap.get("schema") != 1 or not SAFE.match(host) or "collected_at" not in snap:
        raise HTTPException(422, "expected a collector snapshot (schema 1, host, collected_at)")
    path = snapshot_dir() / f"{host}.json"
    path.write_text(json.dumps(snap, sort_keys=True))
    return {"stored": path.name}


@app.get("/report")
def report():
    return _report()


@app.get("/hosts/{host}")
def host(host: str):
    r = _report()
    if host not in r["hosts"]:
        raise HTTPException(404, "unknown host")
    return r["hosts"][host]


@app.get("/remediation")
def remediation():
    return _report()["remediation"]
