"""Backup evidence: snapshot freshness against the RPO, and a recent, passing restore test."""

from __future__ import annotations

import datetime as dt


def review(snap: dict, settings: dict, now: dt.datetime) -> list[dict]:
    b = snap.get("backup") or {}
    cfg = settings["backup"]
    out = []
    status, test = b.get("status"), b.get("restore_test")
    if not status:
        out.append({"kind": "no_backup", "detail": "no backup status reported"})
    else:
        age_h = (now - dt.datetime.fromisoformat(status["last_snapshot_at"])).total_seconds() / 3600
        if status.get("exit_code", 0) != 0:
            out.append({"kind": "backup_failed", "detail": f"last backup run exited {status['exit_code']}"})
        if age_h > cfg["rpo_hours"]:
            out.append({"kind": "rpo_breach", "detail": f"last snapshot {age_h:.0f}h ago (RPO {cfg['rpo_hours']}h)"})
    if not test:
        out.append({"kind": "no_restore_test", "detail": "no restore test evidence"})
    else:
        age_d = (now - dt.datetime.fromisoformat(test["tested_at"])).days
        if not test.get("passed") or test.get("files_verified", 0) == 0:
            out.append(
                {
                    "kind": "restore_test_failed",
                    "detail": f"restore of {test.get('snapshot')} on {test['tested_at'][:10]}: {test.get('detail', 'failed')}",
                }
            )
        elif age_d > cfg["restore_test_max_age_days"]:
            out.append(
                {"kind": "restore_test_stale", "detail": f"last successful restore test {age_d} days ago (limit {cfg['restore_test_max_age_days']})"}
            )
    return out
