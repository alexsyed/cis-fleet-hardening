"""Markdown fleet report."""

from __future__ import annotations


def render(report: dict) -> str:
    s = report["summary"]
    out = [
        "# Fleet hardening report",
        "",
        f"{s['reporting']}/{s['hosts']} hosts reporting, {len(s['fully_compliant'])} fully compliant, "
        f"check pass rate {s['check_pass_rate']:.1%}, {s['unverifiable']} checks unverifiable.",
        "",
    ]
    if s["not_reporting"]:
        out += [f"- not reporting: {', '.join(s['not_reporting'])}"]
    for e in report["exceptions"]["expired"]:
        out += [f"- expired exception: {e}"]
    if report["regressions"]:
        out += ["", "## New failures since the last run", ""] + [f"- {r}" for r in report["regressions"]]
    out += ["", "## Checks", "", "| check | severity | failing | excepted | unverifiable |", "|---|---|---|---|---|"]
    for r in report["by_check"]:
        if r["failing"] or r["excepted"] or r["error"]:
            cells = [", ".join(r[k]) or "-" for k in ("failing", "excepted", "error")]
            out.append(f"| {r['check']} {r['title']} | {r['severity']} | " + " | ".join(cells) + " |")
    rows = []
    for name, h in report["hosts"].items():
        rows += [f"| {name} | access | {f['severity']} | {f['user']}: {f['detail']} |" for f in h["access"]]
        for f in h["patching"]:
            what = " ".join(x for x in (f.get("package", "reboot"), f.get("advisory")) if x)
            rows.append(f"| {name} | patching | {f.get('severity', '-')} | {what} pending {f['age_days']}d (SLA {f['sla_days']}d) |")
        rows += [f"| {name} | backup | - | {f['detail']} |" for f in h["backup"]]
    if rows:
        out += ["", "## Access, patching and backup findings", "", "| host | area | severity | finding |", "|---|---|---|---|", *rows]
    if report["remediation"]:
        out += ["", "## Remediation", ""]
        out += [f"- `{p['command']}` ({', '.join(p['checks'])})" for p in report["remediation"]]
    return "\n".join(out) + "\n"
