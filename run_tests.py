"""Run the review and three validation cases."""
import csv, os, subprocess, sys
base = open("input/practice-data.csv", encoding="utf-8").read().rstrip("\n")
synthetic = {"T02": "EVENT-9002,LAB-01,Repair,,login,allow", "T03": "EVENT-9003,LAB-01,Repair,low,malware,allow"}
cases = [("T01", "Normal input", "24 accepted, 0 rejected", ["accepted=24 rejected=0"]),
         ("T02", "Missing or empty input", "Synthetic row with blank severity is rejected", ["rejected=1", "missing severity"]),
         ("T03", "Constraint violation", "Synthetic row with unsupported event_type is rejected", ["rejected=1", "invalid event_type malware"])]
results = []
for tid, name, expected, must in cases:
    src, out = "input/practice-data.csv", "output"
    if tid in synthetic:
        src, out = f"tests/{tid}_synthetic.csv", f"tests/{tid}"
        os.makedirs(out, exist_ok=True)
        open(src, "w").write(base + "\n" + synthetic[tid] + "\n")
    p = subprocess.run([sys.executable, "review_lab.py", src, out], capture_output=True, text=True)
    log = p.stdout + p.stderr
    open(f"evidence/{tid}.log", "w").write(log)
    ok = p.returncode == 0 and all(m in log for m in must)
    results.append([tid, name, expected, " | ".join(log.strip().splitlines()), "PASS" if ok else "FAIL", f"evidence/{tid}.log"])
    print(tid, results[-1][4], results[-1][3])
with open("output/validation-results.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["test_id", "test_case", "expected", "observed", "pass_fail", "evidence"])
    w.writerows(results)
