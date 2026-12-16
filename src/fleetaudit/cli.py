from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

from fleetaudit import fleet, report
from fleetaudit.policy import Policy


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="fleetaudit")
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("collect", help="collect this host's facts (run as root)")
    c.add_argument("--group", default=None)

    a = sub.add_parser("audit", help="audit a directory of snapshots; exits 1 on high/critical findings")
    a.add_argument("snapshots")
    a.add_argument("--policy", default="policy")
    a.add_argument("--state", default=None, help="JSON file carrying first-seen patch times between runs (read and updated)")
    a.add_argument("--previous", default=None, help="previous JSON report, to list new failures")
    a.add_argument("--now", default=None, help="audit time (ISO 8601); default now")
    a.add_argument("--format", choices=["md", "json"], default="md")

    s = sub.add_parser("serve")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8795)

    args = p.parse_args(argv)
    if args.cmd == "collect":
        from fleetaudit.collector import collect

        print(json.dumps(collect(args.group), indent=1, sort_keys=True))
        return 0
    if args.cmd == "serve":
        import uvicorn

        uvicorn.run("fleetaudit.api:app", host=args.host, port=args.port)
        return 0

    now = dt.datetime.fromisoformat(args.now) if args.now else dt.datetime.now(dt.UTC)
    state = json.loads(Path(args.state).read_text()) if args.state and Path(args.state).exists() else {}
    previous = json.loads(Path(args.previous).read_text()) if args.previous else None
    rep, new_state = fleet.audit(fleet.load_snapshots(args.snapshots), Policy.load(args.policy), now, state, previous)
    if args.state:
        Path(args.state).write_text(json.dumps(new_state, indent=1, sort_keys=True))
    print(json.dumps(rep, indent=1) if args.format == "json" else report.render(rep), end="" if args.format == "md" else "\n")
    severe = any(r["severity"] in ("high",) and r["failing"] for r in rep["by_check"])
    severe |= any(f["severity"] in ("critical", "high") for h in rep["hosts"].values() for f in h["access"])
    severe |= bool(rep["summary"]["not_reporting"] or rep["exceptions"]["expired"])
    return 1 if severe else 0


if __name__ == "__main__":
    sys.exit(main())
