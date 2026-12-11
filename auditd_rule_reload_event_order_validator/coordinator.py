"""Safe audit coordinator implementing generation pinning and fencing."""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass
from typing import Any

from .bounded import BoundedDict, BoundedQueue
from .errors import AuditBypassError, ConflictError, IdentityFenceError
from .journal import Journal
from .ledger import AuditLedger
from .models import (
    AuditRecord,
    GenerationKind,
    Operation,
    ProcessIdentity,
    RawAuditEvent,
    RollbackRecord,
    Rule,
    RuleGeneration,
    SwitchBarrier,
)
from .registry import ProcessRegistry
from .rules import RuleTable, RuleTableLimits


@dataclass(frozen=True)
class CoordinatorLimits:
    max_rule_generations: int = 128
    max_rules_per_generation: int = 64
    max_rule_table_bytes: int = 2_000_000
    max_pending_events: int = 10_000
    max_pending_bytes: int = 1_000_000
    max_processes: int = 4_096
    max_process_bytes: int = 2_000_000
    max_active_operations: int = 4_096
    max_active_bytes: int = 2_000_000
    max_rollback_records: int = 256
    max_rollback_bytes: int = 512_000
    max_ledger_records: int = 100_000
    max_ledger_bytes: int = 64_000_000
    convergence_budget_ms: int = 2_000


class SafeAuditCoordinator:
    """Deterministic coordinator for one complete generation per operation.

    The model is synchronous and deterministic.  Time is supplied by scenario
    steps in logical milliseconds; no wall-clock or real system call is used.
    """

    def __init__(
        self,
        seed: int = 7,
        limits: CoordinatorLimits | None = None,
        journal: Journal | None = None,
        worker_id: str = "audit-worker",
        boot_id: str = "boot-82592",
        initial_rules: list[Rule] | tuple[Rule, ...] | None = None,
        initial_at_ms: int = 0,
    ) -> None:
        self.seed = int(seed)
        self.limits = limits or CoordinatorLimits()
        self.worker_id = worker_id
        self.boot_id = boot_id
        self.journal = journal or Journal()

        self.rules = RuleTable(
            RuleTableLimits(
                max_generations=self.limits.max_rule_generations,
                max_rules_per_generation=self.limits.max_rules_per_generation,
                max_table_bytes=self.limits.max_rule_table_bytes,
            )
        )
        self.processes = ProcessRegistry(
            max_processes=self.limits.max_processes,
            max_bytes=self.limits.max_process_bytes,
        )
        self.pending = BoundedQueue(
            "pending_events",
            max_items=self.limits.max_pending_events,
            max_bytes=self.limits.max_pending_bytes,
        )
        self.active = BoundedDict(
            "active_operations",
            max_entries=self.limits.max_active_operations,
            max_bytes=self.limits.max_active_bytes,
        )
        self.rollbacks = BoundedDict(
            "rollback_records",
            max_entries=self.limits.max_rollback_records,
            max_bytes=self.limits.max_rollback_bytes,
        )
        self.ledger = AuditLedger(
            max_records=self.limits.max_ledger_records,
            max_bytes=self.limits.max_ledger_bytes,
        )

        self.barriers: list[SwitchBarrier] = []
        self.worker_incarnation = 1
        self.worker_epoch_id = self.epoch_id(self.worker_incarnation)
        self.worker_epoch_history: list[tuple[int, str]] = [
            (self.worker_incarnation, self.worker_epoch_id)
        ]
        self.counters: Counter[str] = Counter()
        self.blocked_bypasses: list[dict[str, Any]] = []
        self._recovered_raw: list[RawAuditEvent] = []

        if initial_rules is not None:
            self.install_generation(
                initial_rules,
                initial_at_ms,
                kind=GenerationKind.INITIAL,
                note="initial immutable rule set",
            )

    def epoch_id(self, incarnation: int) -> str:
        return f"{self.worker_id}#inc{incarnation}#{self.boot_id}"

    def install_generation(
        self,
        rules: list[Rule] | tuple[Rule, ...],
        now_ms: int,
        kind: GenerationKind | str = GenerationKind.RELOAD,
        parent_id: int | None = None,
        restored_from_id: int | None = None,
        rollback_id: str | None = None,
        note: str = "",
    ):
        generation = self.rules.install(
            rules,
            created_at_ms=int(now_ms),
            kind=kind,
            parent_id=parent_id,
            restored_from_id=restored_from_id,
            rollback_id=rollback_id,
            note=note,
        )
        self.journal.append(
            "generation.installed",
            at_ms=int(now_ms),
            generation=generation.to_dict(),
            active_id=generation.generation_id,
        )
        self.counters["generations_installed"] += 1
        return generation

    def register_process(self, identity: ProcessIdentity, now_ms: int = 0) -> ProcessIdentity:
        self.processes.register(identity)
        self.journal.append(
            "process.registered",
            at_ms=int(now_ms),
            process=identity.to_dict(),
        )
        self.counters["processes_registered"] += 1
        return identity

    def _resolve_identity(self, operation: Operation) -> ProcessIdentity:
        if operation.process_token:
            identity = self.processes.get(operation.process_token)
            if identity is not None:
                return identity

        candidates = [
            identity
            for identity in self.processes.map.values()
            if isinstance(identity, ProcessIdentity)
            and identity.pid == operation.pid
            and identity.incarnation == operation.incarnation
            and identity.pid_namespace == operation.pid_namespace
            and identity.mount_namespace == operation.mount_namespace
        ]
        if len(candidates) == 1:
            return candidates[0]
        if candidates:
            raise IdentityFenceError(
                f"ambiguous process incarnation for op {operation.op_id}: "
                f"{[item.process_token for item in candidates]}"
            )
        raise IdentityFenceError(
            f"operation {operation.op_id} has no registered process identity"
        )

    def begin_operation(self, operation: Operation, now_ms: int) -> Operation:
        identity = self._resolve_identity(operation)
        operation.process_token = identity.process_token

        if not identity.audit_enabled:
            evidence = {
                "op_id": operation.op_id,
                "process_token": identity.process_token,
                "pid": identity.pid,
                "incarnation": identity.incarnation,
                "pid_namespace": identity.pid_namespace,
                "mount_namespace": identity.mount_namespace,
                "syscall": operation.syscall,
                "target": operation.target,
                "at_ms": int(now_ms),
            }
            self.blocked_bypasses.append(evidence)
            self.counters["bypass_blocked"] += 1
            self.journal.append("audit.bypass_blocked", evidence=evidence)
            raise AuditBypassError(
                f"privileged operation {operation.op_id} bypasses audit context: "
                f"{identity.process_token}"
            )

        if operation.op_id in self.active or self.ledger.get_by_op(operation.op_id) is not None:
            raise ConflictError(f"operation {operation.op_id} was already admitted")

        generation = self.rules.active()
        operation.pinned_generation_id = generation.generation_id
        self.active.put(operation.op_id, operation)
        self.journal.append(
            "operation.started",
            at_ms=int(now_ms),
            operation=operation.to_dict(),
            pinned_generation_id=generation.generation_id,
        )
        self.counters["operations_started"] += 1
        return operation

    def submit_raw_event(
        self,
        event: RawAuditEvent,
        now_ms: int | None = None,
        process_immediately: bool = True,
    ) -> RawAuditEvent:
        self.pending.offer(event)
        self.journal.append(
            "raw.event.received",
            at_ms=event.at_ms if now_ms is None else int(now_ms),
            event=event.to_dict(),
        )
        self.counters["raw_events_received"] += 1
        if process_immediately:
            self.process_pending(now_ms)
        return event

    def process_pending(self, now_ms: int | None = None, max_events: int | None = None) -> int:
        processed = 0
        while len(self.pending):
            if max_events is not None and processed >= max_events:
                break
            event = self.pending.poll()
            assert event is not None
            effective_now = int(now_ms if now_ms is not None else event.at_ms)
            self._adjudicate(event, effective_now)
            processed += 1
        return processed

    def _adjudicate(self, event: RawAuditEvent, now_ms: int) -> AuditRecord:
        operation = self.active.get(event.op_id) if event.op_id in self.active else None
        if operation is None:
            existing = self.ledger.get_by_op(event.op_id)
            if existing is not None:
                self.counters["duplicate_operation_events"] += 1
                self.journal.append(
                    "raw.event.duplicate",
                    at_ms=now_ms,
                    op_id=event.op_id,
                    event_uid=event.event_uid,
                    existing_record_id=existing.record_id,
                )
                return existing
            raise IdentityFenceError(
                f"raw event {event.event_uid} references unknown operation {event.op_id}"
            )

        expected_fields = {
            "process_token": operation.process_token,
            "pid": operation.pid,
            "incarnation": operation.incarnation,
            "pid_namespace": operation.pid_namespace,
            "mount_namespace": operation.mount_namespace,
        }
        actual_fields = {
            "process_token": event.process_token,
            "pid": event.pid,
            "incarnation": event.incarnation,
            "pid_namespace": event.pid_namespace,
            "mount_namespace": event.mount_namespace,
        }
        if actual_fields != expected_fields:
            raise IdentityFenceError(
                f"event {event.event_uid} identity does not match pinned operation "
                f"{operation.op_id}: {actual_fields} != {expected_fields}"
            )

        pinned_generation_id = operation.pinned_generation_id or self.rules.active_id
        matches = self.rules.match_operation(operation, pinned_generation_id)
        if matches:
            selected = max(matches, key=lambda rule: (rule.priority, rule.rule_id))
            matched_rule_ids = tuple(rule.rule_id for rule in matches)
            matched_rule_id = selected.rule_id
            verdict = selected.action if selected.action in {"audit", "deny"} else "recorded"
        else:
            matched_rule_ids = ()
            matched_rule_id = "default-privileged-audit"
            verdict = "recorded"

        generation = self.rules.get(pinned_generation_id)
        record = AuditRecord(
            record_id=f"rec-{operation.op_id}-g{pinned_generation_id}",
            op_id=operation.op_id,
            event_uid=event.event_uid,
            generation_id=generation.generation_id,
            generation_hash=generation.content_hash,
            worker_epoch_id=event.worker_epoch_id,
            process_token=operation.process_token or event.process_token,
            pid=operation.pid,
            incarnation=operation.incarnation,
            pid_namespace=operation.pid_namespace,
            mount_namespace=operation.mount_namespace,
            syscall=operation.syscall,
            target=operation.target,
            matched_rule_ids=matched_rule_ids,
            matched_rule_id=matched_rule_id,
            verdict=verdict,
            outcome=event.outcome or operation.outcome,
            operation_started_at_ms=operation.started_at_ms,
            recorded_at_ms=now_ms,
        )
        stored, created = self.ledger.append(record)
        if created:
            self.active.pop(operation.op_id)
            self.counters["records_emitted"] += 1
            self.journal.append(
                "record.committed",
                at_ms=now_ms,
                record=stored.to_dict(),
            )
            self._close_barriers_for_generation(pinned_generation_id, now_ms)
        return stored

    def _close_barriers_for_generation(self, generation_id: int, now_ms: int) -> None:
        for barrier in self.barriers:
            if barrier.status != "open" or barrier.previous_generation_id != generation_id:
                continue
            still_active = any(
                operation.pinned_generation_id == generation_id
                for operation in self.active.values()
                if isinstance(operation, Operation)
            )
            if still_active:
                continue
            barrier.status = "converged"
            barrier.converged_at_ms = int(now_ms)
            barrier.latency_ms = max(0, int(now_ms) - barrier.requested_at_ms)
            self.journal.append(
                "switch.converged",
                at_ms=now_ms,
                barrier=barrier.to_dict(),
            )

    def drain(self, now_ms: int | None = None) -> int:
        processed = self.process_pending(now_ms)
        final_now = now_ms if now_ms is not None else self._last_logical_time()
        for barrier in self.barriers:
            if barrier.status == "open":
                self._close_barriers_for_generation(
                    barrier.previous_generation_id, final_now
                )
        return processed

    def _last_logical_time(self) -> int:
        times = [
            int(entry.get("at_ms", 0))
            for entry in self.journal.entries
            if isinstance(entry.get("at_ms"), int)
        ]
        return max(times) if times else 0

    def reload_rules(
        self,
        rules: list[Rule] | tuple[Rule, ...],
        now_ms: int,
        reason: str = "hot-reload",
        note: str = "",
    ) -> tuple[Any, SwitchBarrier]:
        previous_id = self.rules.active_id
        generation = self.install_generation(
            rules,
            now_ms,
            kind=GenerationKind.RELOAD,
            parent_id=previous_id,
            note=f"{reason}: {note}".strip(": "),
        )
        boundary = tuple(
            operation.op_id
            for operation in self.active.values()
            if isinstance(operation, Operation)
            and operation.pinned_generation_id == previous_id
        )
        barrier = SwitchBarrier(
            barrier_id=f"barrier-{len(self.barriers) + 1:04d}",
            kind="reload",
            requested_at_ms=int(now_ms),
            installed_at_ms=int(now_ms),
            previous_generation_id=previous_id,
            new_generation_id=generation.generation_id,
            boundary_op_ids=boundary,
        )
        self.barriers.append(barrier)
        self.journal.append(
            "switch.opened",
            at_ms=int(now_ms),
            reason=reason,
            barrier=barrier.to_dict(),
        )
        if not barrier.boundary_op_ids:
            barrier.status = "converged"
            barrier.converged_at_ms = int(now_ms)
            barrier.latency_ms = 0
            self.journal.append(
                "switch.converged",
                at_ms=int(now_ms),
                barrier=barrier.to_dict(),
            )
        self.counters["rule_reloads"] += 1
        return generation, barrier

    def rollback_to_generation(
        self,
        target_generation_id: int,
        now_ms: int,
        reason: str = "rollback",
    ) -> tuple[Any, RollbackRecord, SwitchBarrier]:
        source = self.rules.active()
        target = self.rules.get(target_generation_id)
        target_by_id = {rule.rule_id: rule for rule in target.rules}
        revoked: list[str] = []
        for rule in source.rules:
            target_rule = target_by_id.get(rule.rule_id)
            if target_rule is None or target_rule != rule:
                revoked.append(rule.rule_id)
        revoked_ids = tuple(sorted(set(revoked)))

        rollback_id = f"rb-{len(self.rollbacks) + 1:04d}"
        restored = self.install_generation(
            target.rules,
            now_ms,
            kind=GenerationKind.ROLLBACK,
            parent_id=source.generation_id,
            restored_from_id=target.generation_id,
            rollback_id=rollback_id,
            note=reason,
        )
        record = RollbackRecord(
            rollback_id=rollback_id,
            requested_at_ms=int(now_ms),
            source_generation_id=source.generation_id,
            target_snapshot_generation_id=target.generation_id,
            restored_generation_id=restored.generation_id,
            reason=reason,
            restored_rule_hash=restored.content_hash,
            revoked_rule_ids=revoked_ids,
        )
        self.rollbacks.put(rollback_id, record)
        self.journal.append(
            "rollback.committed",
            at_ms=int(now_ms),
            rollback=record.to_dict(),
        )

        boundary = tuple(
            operation.op_id
            for operation in self.active.values()
            if isinstance(operation, Operation)
            and operation.pinned_generation_id == source.generation_id
        )
        barrier = SwitchBarrier(
            barrier_id=f"barrier-{len(self.barriers) + 1:04d}",
            kind="rollback",
            requested_at_ms=int(now_ms),
            installed_at_ms=int(now_ms),
            previous_generation_id=source.generation_id,
            new_generation_id=restored.generation_id,
            boundary_op_ids=boundary,
        )
        self.barriers.append(barrier)
        self.journal.append(
            "switch.opened",
            at_ms=int(now_ms),
            reason=reason,
            barrier=barrier.to_dict(),
        )
        if not barrier.boundary_op_ids:
            barrier.status = "converged"
            barrier.converged_at_ms = int(now_ms)
            barrier.latency_ms = 0
            self.journal.append(
                "switch.converged",
                at_ms=int(now_ms),
                barrier=barrier.to_dict(),
            )
        self.counters["rollbacks"] += 1
        return restored, record, barrier

    def restart_worker(self, now_ms: int, reason: str = "worker-restart") -> str:
        old_epoch = self.worker_epoch_id
        new_incarnation = self.worker_incarnation + 1
        new_epoch = self.epoch_id(new_incarnation)
        self.journal.append(
            "worker.restarted",
            at_ms=int(now_ms),
            reason=reason,
            old_worker_epoch_id=old_epoch,
            new_worker_epoch_id=new_epoch,
            new_incarnation=new_incarnation,
            pending_events=len(self.pending),
            active_operations=len(self.active),
            ledger_records=len(self.ledger),
        )
        recovered = self.recover(
            self.journal,
            limits=self.limits,
            seed=self.seed,
            worker_id=self.worker_id,
            boot_id=self.boot_id,
        )
        self.__dict__.update(recovered.__dict__)
        return self.worker_epoch_id

    @classmethod
    def recover(
        cls,
        journal: Journal,
        limits: CoordinatorLimits | None = None,
        seed: int = 7,
        worker_id: str = "audit-worker",
        boot_id: str = "boot-82592",
    ) -> "SafeAuditCoordinator":
        coordinator = cls(
            seed=seed,
            limits=limits,
            journal=journal,
            worker_id=worker_id,
            boot_id=boot_id,
            initial_rules=None,
        )

        for entry in journal.entries:
            kind = entry.get("kind")
            if kind == "generation.installed":
                generation = RuleGeneration.from_dict(entry["generation"])
                coordinator.rules.restore_generation(generation)
                coordinator.rules.active_id = int(
                    entry.get("active_id", generation.generation_id)
                )
            elif kind == "process.registered":
                coordinator.processes.register(ProcessIdentity.from_dict(entry["process"]))
            elif kind == "operation.started":
                operation = Operation.from_dict(entry["operation"])
                coordinator.active.put(operation.op_id, operation)
            elif kind == "raw.event.received":
                coordinator._recovered_raw.append(RawAuditEvent.from_dict(entry["event"]))
            elif kind == "record.committed":
                record = AuditRecord.from_dict(entry["record"])
                coordinator.ledger.restore(record)
                coordinator.active.pop(record.op_id, None)
            elif kind == "rollback.committed":
                rollback = RollbackRecord.from_dict(entry["rollback"])
                coordinator.rollbacks.put(rollback.rollback_id, rollback)
            elif kind == "switch.opened":
                coordinator.barriers.append(SwitchBarrier.from_dict(entry["barrier"]))
            elif kind == "switch.converged":
                updated = SwitchBarrier.from_dict(entry["barrier"])
                for index, barrier in enumerate(coordinator.barriers):
                    if barrier.barrier_id == updated.barrier_id:
                        coordinator.barriers[index] = updated
                        break
            elif kind == "worker.restarted":
                coordinator.worker_incarnation = int(entry["new_incarnation"])
                coordinator.worker_epoch_id = str(entry["new_worker_epoch_id"])
                coordinator.worker_epoch_history.append(
                    (coordinator.worker_incarnation, coordinator.worker_epoch_id)
                )
            elif kind == "audit.bypass_blocked":
                coordinator.blocked_bypasses.append(dict(entry.get("evidence", {})))

        for event in coordinator._recovered_raw:
            if coordinator.ledger.get_by_op(event.op_id) is None:
                coordinator.pending.offer(event)

        coordinator.counters = Counter(
            {
                "processes_registered": sum(
                    1 for entry in journal.entries if entry.get("kind") == "process.registered"
                ),
                "operations_started": sum(
                    1 for entry in journal.entries if entry.get("kind") == "operation.started"
                ),
                "raw_events_received": len(coordinator._recovered_raw),
                "records_emitted": len(coordinator.ledger),
                "rule_reloads": sum(
                    1
                    for entry in journal.entries
                    if entry.get("kind") == "generation.installed"
                    and entry.get("generation", {}).get("kind") == "reload"
                ),
                "rollbacks": len(coordinator.rollbacks),
                "worker_restarts": sum(
                    1 for entry in journal.entries if entry.get("kind") == "worker.restarted"
                ),
                "bypass_blocked": len(coordinator.blocked_bypasses),
            }
        )
        return coordinator

    def memory_report(self) -> dict[str, Any]:
        return {
            "limits": asdict(self.limits),
            "rule_table": self.rules.metrics(),
            "pending_events": self.pending.metrics(),
            "process_map": self.processes.metrics(),
            "active_operations": self.active.metrics(),
            "rollback_records": self.rollbacks.metrics(),
            "audit_ledger": self.ledger.metrics(),
        }

    def snapshot(self) -> dict[str, Any]:
        return {
            "seed": self.seed,
            "worker_id": self.worker_id,
            "worker_epoch_id": self.worker_epoch_id,
            "worker_incarnation": self.worker_incarnation,
            "active_generation_id": self.rules.active_id,
            "counters": dict(self.counters),
            "barriers": [barrier.to_dict() for barrier in self.barriers],
            "blocked_bypasses": list(self.blocked_bypasses),
            "memory": self.memory_report(),
            "ledger_fingerprint": self.ledger.fingerprint(),
            "journal_entries": len(self.journal.entries),
        }
