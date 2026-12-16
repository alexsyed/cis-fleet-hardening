# cis-fleet-hardening

CIS-aligned hardening for Ubuntu and RHEL fleets, enforced by Ansible and proven by a separate collector and audit engine.

- **Ansible roles** harden SSH (validated drop-in with strong ciphers, MACs and key exchange only), kernel and network sysctls, auditd rules, password ageing, sudo, automatic security updates, chrony, and restic backups with a monthly restore test. Rollouts are batched at 25%, and changes are validated with `sshd -t` and `visudo -cf` before they land.
- **A single-file collector**, standard library only and runnable on RHEL 9's Python 3.9, records what each host actually does. That includes effective `sshd -T` config, live sysctls, loaded audit rules, services, file modes, accounts, sudoers, SSH key fingerprints, pending security updates and backup evidence. It never copies password hashes.
- **The audit engine** runs 25 checks per host and adds four reviews:
  - access, against the HR roster and the SSH key registry;
  - patch SLAs, measured from first sighting;
  - backup RPO and restore-test freshness;
  - fleet roll-up: hosts that stopped reporting, new failures since the last run, time-boxed exceptions, and targeted remediation commands.

## Layout

```
ansible/
  site.yml / collect.yml         converge (tags: ssh, sysctl, auditd, accounts, sudo, patching, time, backup) / fetch snapshots
  roles/ssh_hardening            00-hardening.conf drop-in, validated with sshd -t
  roles/sysctl_hardening         /etc/sysctl.d/60-hardening.conf (ip_forward per group: k8s nodes route)
  roles/auditd                   rotation, CIS rules (identity, sudoers, time, logins, privileged commands, modules)
  roles/accounts                 login.defs ageing, inactive lock, shadow perms, UID 0 guard, sudo via approved groups only,
                                 unmanaged sudoers.d files quarantined
  roles/patching                 unattended-upgrades (security origin) / dnf-automatic (security only)
  roles/time_sync                chrony
  roles/backup_restic            daily backup + monthly restore test, both writing evidence JSON for the collector
  roles/collector                installs the collector, optional daily push to the audit service
  molecule/default               Ubuntu 22.04 + Rocky 9: converge, idempotence, then audit with fleetaudit
policy/                          thresholds (fleet.yaml), HR roster, approved key fingerprints, exceptions
src/fleetaudit/
  collector.py                   host-side, stdlib only; pure parsers for sshd -T, shadow, lastlog, apt/dnf, sudoers, keys
  checks.py                      SSH, sysctl, auditd, time, patching, accounts and sudo checks with remediation tags
  access.py / patching.py / backups.py   reviews
  fleet.py / report.py           roll-up, regressions, exceptions, remediation plan, markdown
  api.py / cli.py                FastAPI service (hosts POST snapshots) and CLI
azure-pipelines.yml              lint, tests, ansible-lint, molecule; nightly collect-and-audit against production
```

## Quickstart

```bash
pip install -e ".[dev]"
pytest -q                                                   # 29 tests

fleetaudit audit tests/fixtures/snapshots --state tests/fixtures/state.json --now 2026-12-15T12:00:00+00:00
fleetaudit serve                                            # POST /snapshots, GET /report, /hosts/{host}, /remediation on :8795

# against real hosts
cd ansible
ansible-playbook site.yml --check --diff                    # what would change
ansible-playbook collect.yml                                # snapshots/<host>.json
fleetaudit audit snapshots --policy ../policy --state fleet-state.json --previous last-report.json
```

The audit exits with status 1 in any of these cases: a high-severity check fails, an access finding is high or critical, a host is not reporting, or an exception has expired.

## What the fixtures show

The fixtures are five snapshots in the collector's format. Each host carries a different kind of drift. The audit time is 2026-12-15 12:00 UTC.

| host | state | what the audit reports |
|---|---|---|
| web-01 (Ubuntu) | hardened | all 25 checks pass; no access, patch or backup findings |
| web-02 (Ubuntu) | drifted | see the breakdown below |
| db-01 (Rocky 9) | patched but not rebooted | important `openssl-libs` update 10 days pending, within its 30-day SLA; reboot pending 21 days (limit 14); last backup 40h ago (RPO 26h) |
| k8s-node-07 | routes pod traffic | `ip_forward=1` shown as excepted by EXC-031 (owner, ticket, expiry), not failing |
| bastion-01 | last reported 5 days ago, `sshd` probe failed | listed as not reporting; its 7 SSH checks are "could not verify" with the probe error, not passed |

The web-02 findings:

- **Configuration:** root login, password authentication and `aes128-cbc` enabled; auditd failed; passwordless `sudo ALL` for `cho.min`.
- **Access:**
  - terminated `dev.patel` still usable through an SSH key and sudo via `%sre`: critical;
  - an unregistered key for `ana.ruiz`;
  - unknown account `tmpvendor`.
- **Patching:** `openssl` security update pending 41 days (SLA 30).
- **Backup:** last restore test 50 days ago.

Fleet summary: 4 of 5 hosts reporting, 2 fully compliant, 94.9% check pass rate on reporting hosts. The remediation plan is three targeted runs (`--tags ssh`, `auditd`, `sudo`) limited to web-02. Bastion is excluded until it reports again.

## Design decisions

- [ADR 0001](docs/adr/0001-enforce-with-ansible-prove-with-a-separate-audit.md): enforce with Ansible, prove with a separate collector and audit
- [ADR 0002](docs/adr/0002-access-reviews-against-the-source-of-truth.md): access reviews against HR and the key registry
- [ADR 0003](docs/adr/0003-patch-slas-and-restore-tested-backups.md): first-sighting patch SLAs, restore-tested backups

Check ids are this repository's own. Titles follow CIS Benchmark wording for Ubuntu and RHEL, but section numbers differ between benchmark versions, so they are not used as keys.
