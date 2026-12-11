import unittest

from auditd_rule_reload_event_order_validator.invariants import check_run
from auditd_rule_reload_event_order_validator.scenarios import (
    build_primary_script,
    execute_script,
    run_primary,
)
from auditd_rule_reload_event_order_validator.validator import run_primary_validation


class PrimaryScenarioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario_run = run_primary()
        cls.violations = check_run(cls.scenario_run)
        cls.report = run_primary_validation()

    def test_primary_scenario_has_no_invariant_violations(self) -> None:
        self.assertEqual(self.violations, [])
        self.assertTrue(self.report["passed"])
        self.assertEqual(self.report["violations"], [])

    def test_each_admitted_operation_has_exactly_one_record(self) -> None:
        ledger = self.scenario_run.coordinator.ledger
        self.assertEqual(len(ledger), 11)
        self.assertEqual(len({record.op_id for record in ledger.records}), 11)
        self.assertEqual(
            self.scenario_run.coordinator.counters["records_emitted"],
            self.scenario_run.script.expected_admitted_operations,
        )
        self.assertEqual(self.scenario_run.coordinator.ledger.conflicts, 0)

    def test_generation_is_pinned_at_operation_start(self) -> None:
        records = {
            record.op_id: record
            for record in self.scenario_run.coordinator.ledger.records
        }
        self.assertEqual(records["op-mount-old-001"].generation_id, 1)
        self.assertEqual(records["op-container-mount-002"].generation_id, 1)
        self.assertEqual(records["op-pid-reuse-old-003"].generation_id, 1)
        self.assertEqual(records["op-unaffected-2"].generation_id, 2)
        self.assertEqual(records["op-g2-overlay-006"].generation_id, 2)
        self.assertEqual(records["op-g2-debug-008"].generation_id, 2)
        self.assertEqual(records["op-after-rollback-007"].generation_id, 3)
        self.assertEqual(records["op-unaffected-4"].generation_id, 3)

    def test_pid_and_event_id_reuse_are_fenced(self) -> None:
        ledger = self.scenario_run.coordinator.ledger
        old = ledger.get_by_op("op-pid-reuse-old-003")
        new = ledger.get_by_op("op-pid-reuse-new-005")
        self.assertIsNotNone(old)
        self.assertIsNotNone(new)
        self.assertEqual((old.pid, old.incarnation), (2001, 1))
        self.assertEqual((new.pid, new.incarnation), (2001, 2))
        self.assertNotEqual(old.process_token, new.process_token)
        self.assertNotEqual(old.event_uid, new.event_uid)
        self.assertTrue(old.event_uid.endswith("audit-seq-7"))
        self.assertTrue(new.event_uid.endswith("audit-seq-7"))

    def test_bypass_is_blocked_and_not_audited_as_success(self) -> None:
        self.assertEqual(len(self.scenario_run.blocked_bypasses), 1)
        self.assertIsNone(
            self.scenario_run.coordinator.ledger.get_by_op("op-bypass-004")
        )
        self.assertEqual(
            self.scenario_run.coordinator.counters["bypass_blocked"], 1
        )

    def test_rollback_creates_new_generation_and_fences_inflight_ops(self) -> None:
        coordinator = self.scenario_run.coordinator
        rollback = list(coordinator.rollbacks.values())[0]
        active = coordinator.rules.active()
        self.assertEqual(active.generation_id, rollback.restored_generation_id)
        self.assertEqual(
            active.content_hash,
            coordinator.rules.get(rollback.target_snapshot_generation_id).content_hash,
        )
        self.assertNotIn("rule-revoked-debug-mount-v2", active.rule_ids)

        after = coordinator.ledger.get_by_op("op-after-rollback-007")
        debug_inflight = coordinator.ledger.get_by_op("op-g2-debug-008")
        self.assertEqual(after.generation_id, 3)
        self.assertEqual(after.matched_rule_id, "rule-mount-all-v1")
        self.assertEqual(debug_inflight.generation_id, 2)
        self.assertEqual(
            debug_inflight.matched_rule_id,
            "rule-revoked-debug-mount-v2",
        )

    def test_switch_converges_within_two_seconds(self) -> None:
        barriers = self.scenario_run.coordinator.barriers
        self.assertTrue(barriers)
        for barrier in barriers:
            self.assertEqual(barrier.status, "converged")
            self.assertIsNotNone(barrier.latency_ms)
            self.assertLessEqual(barrier.latency_ms, 2000)
        self.assertEqual(max(barrier.latency_ms for barrier in barriers), 220)

    def test_memory_containers_are_within_hard_caps(self) -> None:
        report = self.report["memory"]
        for section in (
            "rule_table",
            "pending_events",
            "process_map",
            "rollback_records",
            "audit_ledger",
        ):
            metrics = report[section]
            self.assertLessEqual(metrics["peak_bytes"], metrics["max_bytes"], section)
            if "peak_entries" in metrics:
                self.assertLessEqual(
                    metrics["peak_entries"], metrics["max_entries"], section
                )
            elif "peak_items" in metrics:
                self.assertLessEqual(
                    metrics["peak_items"], metrics["max_items"], section
                )
            else:
                self.assertLessEqual(
                    metrics["peak_records"], metrics["max_records"], section
                )
            self.assertEqual(metrics.get("rejected", 0), 0, section)

    def test_replay_is_deterministic(self) -> None:
        replay = execute_script(build_primary_script())
        self.assertEqual(replay.fingerprint, self.scenario_run.fingerprint)
        self.assertEqual(replay.coordinator.snapshot()["active_generation_id"], 3)


if __name__ == "__main__":
    unittest.main()
