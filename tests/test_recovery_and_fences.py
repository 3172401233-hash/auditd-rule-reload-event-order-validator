import tempfile
import unittest
from pathlib import Path

from auditd_rule_reload_event_order_validator.coordinator import CoordinatorLimits, SafeAuditCoordinator
from auditd_rule_reload_event_order_validator.errors import CapacityExceededError, IdentityFenceError
from auditd_rule_reload_event_order_validator.journal import Journal
from auditd_rule_reload_event_order_validator.models import Operation, ProcessIdentity, RawAuditEvent
from auditd_rule_reload_event_order_validator.scenarios import primary_rules_v1, worker_epoch


class RecoveryAndFenceTests(unittest.TestCase):
    def test_durable_journal_recovers_generation_ledger_and_restart_epoch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            journal_path = Path(tmp) / "audit-journal.jsonl"
            journal = Journal(journal_path)
            coordinator = SafeAuditCoordinator(
                seed=11, journal=journal, initial_rules=primary_rules_v1()
            )
            old_identity = ProcessIdentity(
                pid=7001, incarnation=1, start_time_ms=0,
                pid_namespace="pidns-recovery-old", mount_namespace="mnt-recovery-old",
            )
            coordinator.register_process(old_identity, 0)
            operation = Operation(
                op_id="recovery-op-1", pid=7001, incarnation=1,
                pid_namespace="pidns-recovery-old", mount_namespace="mnt-recovery-old",
                syscall="mount", target="/old/path", started_at_ms=10,
                capabilities=("CAP_SYS_ADMIN",), process_token=old_identity.process_token,
            )
            coordinator.begin_operation(operation, 10)
            event = RawAuditEvent(
                op_id="recovery-op-1", event_seq=3,
                worker_epoch_id=worker_epoch(1), at_ms=20,
                syscall="mount", target="/old/path",
                process_token=old_identity.process_token, pid=7001, incarnation=1,
                pid_namespace="pidns-recovery-old", mount_namespace="mnt-recovery-old",
            )
            coordinator.submit_raw_event(event, now_ms=20)
            self.assertEqual(len(coordinator.ledger), 1)

            new_epoch = coordinator.restart_worker(30)
            self.assertEqual(new_epoch, worker_epoch(2))

            recovered = SafeAuditCoordinator.recover(Journal(journal_path))
            self.assertEqual(len(recovered.ledger), 1)
            self.assertEqual(recovered.worker_epoch_id, worker_epoch(2))
            self.assertEqual(recovered.rules.active_id, 1)
            self.assertEqual(recovered.ledger.get_by_op("recovery-op-1").generation_id, 1)

            new_identity = ProcessIdentity(
                pid=7001, incarnation=2, start_time_ms=40,
                pid_namespace="pidns-recovery-new", mount_namespace="mnt-recovery-new",
            )
            recovered.register_process(new_identity, 40)
            reused_operation = Operation(
                op_id="recovery-op-2", pid=7001, incarnation=2,
                pid_namespace="pidns-recovery-new", mount_namespace="mnt-recovery-new",
                syscall="mount", target="/new/path", started_at_ms=50,
                capabilities=("CAP_SYS_ADMIN",), process_token=new_identity.process_token,
            )
            recovered.begin_operation(reused_operation, 50)
            reused_event = RawAuditEvent(
                op_id="recovery-op-2", event_seq=3,
                worker_epoch_id=recovered.worker_epoch_id, at_ms=60,
                syscall="mount", target="/new/path",
                process_token=new_identity.process_token, pid=7001, incarnation=2,
                pid_namespace="pidns-recovery-new", mount_namespace="mnt-recovery-new",
            )
            recovered.submit_raw_event(reused_event, now_ms=60)

            self.assertEqual(len(recovered.ledger), 2)
            old_record = recovered.ledger.get_by_op("recovery-op-1")
            new_record = recovered.ledger.get_by_op("recovery-op-2")
            self.assertNotEqual(old_record.event_uid, new_record.event_uid)
            self.assertNotEqual(old_record.process_token, new_record.process_token)

            recovered.submit_raw_event(event, now_ms=70)
            self.assertEqual(len(recovered.ledger), 2)
            self.assertEqual(recovered.counters["duplicate_operation_events"], 1)

    def test_identity_mismatch_is_rejected_before_ledger_write(self) -> None:
        coordinator = SafeAuditCoordinator(initial_rules=primary_rules_v1())
        identity = ProcessIdentity(
            pid=8001, incarnation=1, start_time_ms=0,
            pid_namespace="pidns-a", mount_namespace="mnt-a",
        )
        coordinator.register_process(identity)
        operation = Operation(
            op_id="fence-op", pid=8001, incarnation=1,
            pid_namespace="pidns-a", mount_namespace="mnt-a",
            syscall="mount", target="/a", started_at_ms=0,
            capabilities=("CAP_SYS_ADMIN",), process_token=identity.process_token,
        )
        coordinator.begin_operation(operation, 0)
        forged = RawAuditEvent(
            op_id="fence-op", event_seq=1, worker_epoch_id=coordinator.worker_epoch_id,
            at_ms=1, syscall="mount", target="/a",
            process_token="proc/forged", pid=8001, incarnation=2,
            pid_namespace="pidns-b", mount_namespace="mnt-b",
        )
        with self.assertRaises(IdentityFenceError):
            coordinator.submit_raw_event(forged, now_ms=1)
        self.assertEqual(len(coordinator.ledger), 0)

    def test_hard_process_capacity_is_enforced(self) -> None:
        limits = CoordinatorLimits(max_processes=1, max_process_bytes=1_000_000)
        coordinator = SafeAuditCoordinator(limits=limits)
        first = ProcessIdentity(pid=9001, incarnation=1, start_time_ms=0,
                                pid_namespace="p1", mount_namespace="m1")
        second = ProcessIdentity(pid=9002, incarnation=1, start_time_ms=0,
                                 pid_namespace="p2", mount_namespace="m2")
        coordinator.register_process(first)
        with self.assertRaises(CapacityExceededError):
            coordinator.register_process(second)

    def test_rule_generation_capacity_is_enforced(self) -> None:
        limits = CoordinatorLimits(max_rule_generations=1)
        coordinator = SafeAuditCoordinator(
            limits=limits, initial_rules=primary_rules_v1()
        )
        with self.assertRaises(CapacityExceededError):
            coordinator.reload_rules(primary_rules_v1(), now_ms=10)


if __name__ == "__main__":
    unittest.main()
