"""Turn supplied observations into defensive findings. Usage: python review_lab.py [input.csv] [output_folder]"""
import csv, sys

FIELDS = ["event_id", "asset", "service", "severity", "event_type", "decision"]
SEVERITY = ["low", "medium", "high"]
ACTIONS = {
    "access_denied": ("Access control",
        "Review who needs access, apply least privilege and alert on repeated denials",
        "Test with an allowed and a disallowed lab account and check both results in the log"),
    "configuration_change": ("Change control",
        "Require an approved change record, compare against a known-good configuration and restrict who can make changes",
        "Match each change to an approval and compare the current configuration with the baseline"),
    "login": ("Authentication",
        "Confirm MFA, strong password and lockout settings, and review high-risk logins",
        "Check the settings and test lockout with a lab account"),
}

def write(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys())
        w.writeheader(); w.writerows(rows)

src = sys.argv[1] if len(sys.argv) > 1 else "input/practice-data.csv"
out = sys.argv[2] if len(sys.argv) > 2 else "output"
base = {r["event_id"]: r for r in csv.DictReader(open("baseline/log_analysis.csv"))}
assets = {r["asset"] for r in base.values()}
allowed = {"asset": assets, "severity": set(SEVERITY), "event_type": set(ACTIONS), "decision": {"allow", "deny", "review"}}
rows = list(csv.DictReader(open(src, encoding="utf-8-sig")))
groups, bad, seen, accepted = {}, [], set(), 0
for r in rows:
    problems = [f"missing {k}" for k in FIELDS if not (r.get(k) or "").strip()]
    problems += [f"invalid {k} {r[k]}" for k, v in allowed.items() if r[k] and r[k] not in v]
    if r["event_id"] in seen:
        problems.append("duplicate event_id")
    seen.add(r["event_id"])
    if problems:
        bad.append(f"{r['event_id']}: " + "; ".join(problems))
        continue
    accepted += 1
    triage = base.get(r["event_id"], {}).get("classification", "not_in_baseline")
    groups.setdefault((r["asset"], r["event_type"]), []).append({**r, "triage": triage})

findings = []
for (asset, etype), ev in groups.items():
    open_ev = [e for e in ev if e["triage"] != "likely_false_positive"]
    if not open_ev:
        continue
    area, fix, check = ACTIONS[etype]
    findings.append({"asset": asset, "area": area,
        "risk": max((e["severity"] for e in open_ev), key=SEVERITY.index),
        "status": "To verify",
        "observation": f"{len(open_ev)} open {etype} event(s); decisions: " +
            ", ".join(f"{d} {sum(e['decision'] == d for e in open_ev)}" for d in ("allow", "deny", "review")),
        "evidence_event_ids": "; ".join(e["event_id"] for e in open_ev),
        "recommendation": fix, "how_to_verify_fix": check})
findings.sort(key=lambda f: (-SEVERITY.index(f["risk"]), f["asset"], f["area"]))
findings = [{"finding_id": f"F{i:02}", **f} for i, f in enumerate(findings, 1)]
if findings:
    write(f"{out}/defensive_findings.csv", findings)
print(f"records={len(rows)} accepted={accepted} rejected={len(bad)} findings={len(findings)}")
for b in bad:
    print("REJECTED", b)
