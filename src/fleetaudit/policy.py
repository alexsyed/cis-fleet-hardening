"""Loads the audit policy: thresholds, HR roster, approved SSH keys and exceptions."""

from __future__ import annotations

import csv
import datetime as dt
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path

import yaml


@dataclass(frozen=True)
class Exception_:
    id: str
    check: str
    hosts: str
    reason: str
    owner: str
    ticket: str
    expires: dt.date

    def covers(self, check: str, host: str) -> bool:
        return self.check == check and fnmatchcase(host, self.hosts)


@dataclass
class Policy:
    settings: dict
    roster: dict[str, dict] = field(default_factory=dict)
    approved_keys: dict[str, list[str]] = field(default_factory=dict)
    exceptions: list[Exception_] = field(default_factory=list)

    @classmethod
    def load(cls, root: str | Path) -> Policy:
        root = Path(root)
        settings = yaml.safe_load((root / "fleet.yaml").read_text())
        roster = {}
        if (root / "roster.csv").exists():
            with (root / "roster.csv").open() as f:
                for row in csv.DictReader(f):
                    roster[row["username"]] = {**row, "privileged": row.get("privileged", "").lower() == "true"}
        keys = yaml.safe_load((root / "approved_keys.yaml").read_text()) if (root / "approved_keys.yaml").exists() else {}
        exc = []
        if (root / "exceptions.yaml").exists():
            for d in (yaml.safe_load((root / "exceptions.yaml").read_text()) or {}).get("exceptions", []) or []:
                missing = [k for k in ("id", "check", "hosts", "reason", "owner", "ticket", "expires") if not d.get(k)]
                if missing:
                    raise ValueError(f"exception {d.get('id', '?')} is missing {missing}")
                exp = d["expires"] if isinstance(d["expires"], dt.date) else dt.date.fromisoformat(str(d["expires"]))
                exc.append(Exception_(d["id"], d["check"], d["hosts"], d["reason"], d["owner"], d["ticket"], exp))
        return cls(settings, roster, keys or {}, exc)
