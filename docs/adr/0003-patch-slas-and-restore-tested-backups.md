# 3. Patch age is measured from first sighting; backups count only when a restore was tested

## Status
Accepted

## Context
Patch SLAs ("critical within 15 days") need a start date. Package managers do not say when an update became available, and using the advisory's publish date penalises hosts for repository mirror lag. Backups are similar: a green backup job proves that bytes were written, not that they can be restored.

## Decision
- **Patch age.** The audit keeps a `first_seen` time per (host, package, version), carried between runs in a small state file. Age is measured from the first snapshot that showed the update pending.
- **SLA by severity.** The SLA comes from the advisory severity where the distribution provides one: dnf `updateinfo` on RHEL. Debian and Ubuntu report only the security origin, so those updates use the `unknown` SLA (30 days).
- **Reboots.** A pending reboot older than 14 days is its own finding, because a patched kernel is not running until the host reboots.
- **Backups and restore tests.** Two timers run on each host. The daily restic backup writes `backup-status.json` with the latest snapshot time and exit code. The monthly restore test restores the latest snapshot to a scratch directory, compares the file count with the snapshot listing, verifies a sample of repository data (`restic check --read-data-subset`), and writes `restore-test.json`.
- **Backup findings.** The audit fails a host whose last snapshot is older than the RPO (26h), whose last run failed, or whose last successful restore test is older than 35 days.

## Consequences
- Rebuilding the state file restarts every patch clock. The nightly pipeline keeps it in pipeline storage, and losing it is visible because the report shows no SLA breaches at all.
- Restore tests use host CPU and bandwidth once a month at a randomised time. The test restores only `backup_restore_test_paths`, not the full backup.
