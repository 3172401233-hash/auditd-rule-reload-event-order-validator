import unittest

from auditd_rule_reload_event_order_validator.invariants import check_run
from auditd_rule_reload_event_order_validator.legacy import run_legacy_negative_control
from auditd_rule_reload_event_order_validator.scenarios import run_stress
from auditd_rule_reload_event_order_validator.validator import REQUIRED_LEGACY_CODES, run_stress_validation


class LegacyNegativeControlTests(unittest.TestCase):
    def test_legacy_control_exposes_all_required_fault_classes(self) -> None:
        report = run_legacy_negative_control()
        codes = {finding["code"] for finding in report["violations"]}
        self.assertTrue(REQUIRED_LEGACY_CODES.issubset(codes), sorted(REQUIRED_LEGACY_CODES - codes))
        self.assertGreaterEqual(len(report["records"]), 5)


class StressTests(unittest.TestCase):
    def test_small_stress_run_is_invariant_clean_and_deterministic(self) -> None:
        run = run_stress(7, operation_count=48)
        violations = check_run(run)
        self.assertEqual(violations, [])
        replay = run_stress(7, operation_count=48)
        self.assertEqual(run.fingerprint, replay.fingerprint)
        self.assertLessEqual(max(b.latency_ms or 0 for b in run.coordinator.barriers), 2000)

    def test_stress_validation_reports_passed_for_seeds(self) -> None:
        for seed in (7, 42):
            report = run_stress_validation(seed, operation_count=60)
            self.assertTrue(report["passed"], report["violations"])
            self.assertTrue(report["replay_match"])
            self.assertEqual(report["violations"], [])
            self.assertLessEqual(report["max_convergence_ms"], 2000)


if __name__ == "__main__":
    unittest.main()
