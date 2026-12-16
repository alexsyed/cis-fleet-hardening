# 1. Ansible enforces; a separate collector and audit engine prove it

## Status
Accepted

## Context
"The playbook ran green" is not evidence that a host is hardened. Hosts drift between runs: hand edits during incidents, packages that drop config files, cloud-init sudo grants, people who leave. A converge run in check mode on a schedule can show drift, but its output is a diff of tasks, not a statement about controls. It also misses everything the roles do not manage, such as accounts created outside Ansible or a key added by hand.

## Decision
- **Enforcement:** Ansible roles (`ssh_hardening`, `sysctl_hardening`, `auditd`, `accounts`, `patching`, `time_sync`, `backup_restic`) converge Ubuntu and RHEL hosts.
  - Config changes are validated before they land (`sshd -t`, `visudo -cf`).
  - Rollouts are batched with `serial: 25%` and `max_fail_percentage`.
  - Molecule converges both families, checks idempotence and then audits the result with the production engine.
- **Evidence:** a single-file collector, standard library only and compatible with Python 3.9 so it runs on RHEL 9's system Python, records what the host *actually* does:
  - `sshd -T` (effective config, not the files), live sysctls, loaded audit rules, service states and file modes;
  - accounts, sudoers, SSH key fingerprints, pending security updates;
  - the backup and restore-test status files.
  - Password hashes are never copied: only whether a hash is set, empty or locked.
- **Assessment:** the audit engine runs checks over snapshots, not over Ansible variables. Each check names the role tag that fixes it, and the report emits targeted `ansible-playbook --tags X --limit hosts --check --diff` commands for failing, reporting hosts only.
- **Failure handling:** a failed probe makes its checks `error` ("could not verify"), never `pass`. A host that stops reporting for more than 36 hours is listed and fails the run.

## Consequences
- Enforcement and audit share thresholds by convention: `group_vars/all.yml` and `policy/fleet.yaml` carry the same values. A change to one without the other shows up as audit failures on freshly converged hosts in Molecule.
- Check ids are this repository's own. Titles follow CIS wording, but benchmark section numbers differ between versions and distributions, so they are not used as keys.
