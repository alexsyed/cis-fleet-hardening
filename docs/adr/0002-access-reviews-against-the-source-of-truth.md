# 2. Access is reviewed against HR and the key registry, not against the last review

## Status
Accepted

## Context
Quarterly access reviews usually mean exporting `/etc/passwd` from each host into a spreadsheet and asking managers to tick boxes. Leavers whose accounts are "locked" can still log in with an SSH key, because a locked password does not stop key authentication. Sudo granted through a group is invisible in a per-user export.

## Decision
Each snapshot is reconciled against `policy/roster.csv` (an HR export: status, team, privileged flag) and `policy/approved_keys.yaml` (the identity provider's SSH key registry, as fingerprints):
- **`leaver_active`** (critical): a terminated user whose account is usable. Usable means a password is set, *or* any authorized key is present.
- **`unknown_account`**: a human-looking account (UID ≥ 1000, login shell) that is not in the roster.
- **`unapproved_sudo`**: a sudo grant, direct or through `%group` (expanded from `/etc/group`), held by someone who is not active, not privileged, or not in an approved team.
- **`unapproved_key`**: an authorized key whose fingerprint is not registered for that user. The fingerprint is computed exactly as `ssh-keygen -lf` prints it.
- **`stale_account`**: an active user with no login for 90 days.

## Consequences
- The review is continuous and evidence-based, and managers only see exceptions.
- The roster and key registry exports are inputs that must be fresh: a stale roster hides leavers. Refresh both from HR and the identity provider before each scheduled audit.
- Service accounts (`root`, `deploy`, `ansible`) are excluded by name. Adding one is a reviewed code change.
