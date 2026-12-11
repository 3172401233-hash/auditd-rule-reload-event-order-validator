#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

python3 --version
python3 -m compileall -q auditd_rule_reload_event_order_validator tests validate.py

python3 -m unittest discover -s tests -p 'test_*.py' -v

python3 validate.py acceptance \
  --seeds 7,42,101,20261212 \
  --stress-ops 240 \
  --output artifacts/audit-acceptance.json \
  --strict

python3 validate.py demo \
  --output artifacts/audit-demo-report.json

python3 - <<'PY'
import json
from pathlib import Path

acceptance_path = Path("artifacts/audit-acceptance.json")
demo_path = Path("artifacts/audit-demo-report.json")
acceptance = json.loads(acceptance_path.read_text(encoding="utf-8"))
demo = json.loads(demo_path.read_text(encoding="utf-8"))

assert acceptance["overall_passed"] is True, acceptance["gate_summary"]
assert acceptance["gate_summary"]["failed"] == 0
assert acceptance["measured"]["max_convergence_ms"] <= 2000
assert acceptance["primary"]["summary"]["unaudited_successful_privileged_operations"] == 0
assert demo["passed"] is True
assert demo["summary"]["final_records"] == 11

print(
    "checks ok: "
    f"{acceptance['gate_summary']['passed']}/{acceptance['gate_summary']['total']} gates; "
    f"max convergence {acceptance['measured']['max_convergence_ms']}ms; "
    f"primary fingerprint {demo['summary']['ledger_fingerprint']}"
)
PY
