"""Print the headline metrics from the last demo run, with trivy DB and machine details."""
import json, platform, sqlite3, subprocess, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from vtl.report import metrics

db = sqlite3.connect(Path(__file__).resolve().parent.parent / "data" / "vtl.db")
db.row_factory = sqlite3.Row
m = metrics(db)["per_run"]
b, a = m["before"], m["after"]
print(json.dumps({"before": b, "after": a}, indent=1))
print(f"raw findings before: {b['open']}; P1 fix-now: {b['by_priority']['P1']} "
      f"({100*b['by_priority']['P1']/b['open']:.1f}% of raw); KEV: {b['kev']}")
print(f"after remediation: closed {a['fixed_this_run']}, open {a['open']}, P1 {a['by_priority']['P1']}, "
      f"KEV {a['kev']}, baseline {b['baseline_compliance_pct']}% -> {a['baseline_compliance_pct']}%")
v = subprocess.run(["trivy", "--version"], capture_output=True, text=True).stdout
print("trivy:", " | ".join(l.strip() for l in v.splitlines() if "Version" in l or "UpdatedAt" in l))
print("machine:", platform.platform(), platform.processor())
