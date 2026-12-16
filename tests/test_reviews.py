import datetime as dt

from conftest import NOW, by_host

from fleetaudit import access, backups, patching


def kinds(findings):
    return sorted((f["kind"], f.get("user")) for f in findings)


def test_access_review_reconciles_against_roster_and_key_registry(snapshots, policy):
    assert access.review(by_host(snapshots, "web-01"), policy, NOW) == []
    f = access.review(by_host(snapshots, "web-02"), policy, NOW)
    assert kinds(f) == [
        ("leaver_active", "dev.patel"),
        ("unapproved_key", "ana.ruiz"),
        ("unapproved_key", "dev.patel"),
        ("unapproved_sudo", "cho.min"),
        ("unapproved_sudo", "dev.patel"),
        ("unknown_account", "tmpvendor"),
    ]
    assert next(x for x in f if x["kind"] == "leaver_active")["severity"] == "critical"


def test_locked_leaver_without_keys_is_fine(snapshots, policy):
    snap = by_host(snapshots, "web-02")
    del snap["authorized_keys"]["dev.patel"]
    snap["groups"]["sre"].remove("dev.patel")
    assert "leaver_active" not in {f["kind"] for f in access.review(snap, policy, NOW)}


def test_stale_accounts(snapshots, policy):
    snap = by_host(snapshots, "web-01")
    snap["lastlog"]["ben.osei"] = "2026-08-01T00:00:00+00:00"
    assert ("stale_account", "ben.osei") in kinds(access.review(snap, policy, NOW))


def test_patch_sla_uses_first_seen(snapshots, policy, state):
    web02 = by_host(snapshots, "web-02")
    f, seen = patching.review(web02, policy.settings, state["first_seen"], NOW)
    assert [(x["package"], x["age_days"], x["sla_days"]) for x in f] == [("openssl", 41, 30)]
    assert all("vim" not in k for k in seen), "non-security updates are not tracked"
    f, seen = patching.review(web02, policy.settings, {}, NOW)
    assert f == [], "first sighting starts the clock"
    assert seen["web-02.prod.internal|openssl|3.0.2-0ubuntu1.18"] == web02["collected_at"]


def test_reboot_pending_and_severity_sla(snapshots, policy, state):
    db = by_host(snapshots, "db-01")
    f, _ = patching.review(db, policy.settings, state["first_seen"], NOW)
    assert [x["kind"] for x in f] == ["reboot_pending"], "important update is 10 days old, inside its 30-day SLA"
    f, _ = patching.review(db, policy.settings, state["first_seen"], NOW + dt.timedelta(days=25))
    assert {x["kind"] for x in f} == {"reboot_pending", "patch_sla"}


def test_backups(snapshots, policy):
    assert backups.review(by_host(snapshots, "web-01"), policy.settings, NOW) == []
    assert [f["kind"] for f in backups.review(by_host(snapshots, "db-01"), policy.settings, NOW)] == ["rpo_breach"]
    assert [f["kind"] for f in backups.review(by_host(snapshots, "web-02"), policy.settings, NOW)] == ["restore_test_stale"]
    snap = by_host(snapshots, "web-01")
    snap["backup"]["restore_test"].update(passed=False, detail="sha256 mismatch on 3 files")
    snap["backup"]["status"]["exit_code"] = 3
    assert sorted(f["kind"] for f in backups.review(snap, policy.settings, NOW)) == ["backup_failed", "restore_test_failed"]
    snap["backup"] = None
    assert sorted(f["kind"] for f in backups.review(snap, policy.settings, NOW)) == ["no_backup", "no_restore_test"]
