import json
import tempfile
import unittest
from pathlib import Path

from auditd_rule_reload_event_order_validator.cli import main
from auditd_rule_reload_event_order_validator.validator import run_acceptance


class CliTests(unittest.TestCase):
    def test_demo_cli_writes_passing_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "demo.json"
            code = main(["demo", "--output", str(output)])
            self.assertEqual(code, 0)
            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertTrue(report["passed"])
            self.assertEqual(report["summary"]["unaudited_successful_privileged_operations"], 0)

    def test_acceptance_function_with_one_small_seed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "acceptance.json"
            report = run_acceptance(seeds=[7], stress_ops=40, output_path=output)
            self.assertTrue(report["overall_passed"], report["gate_summary"])
            self.assertTrue(output.exists())
            self.assertEqual(report["gate_summary"]["failed"], 0)


if __name__ == "__main__":
    unittest.main()
