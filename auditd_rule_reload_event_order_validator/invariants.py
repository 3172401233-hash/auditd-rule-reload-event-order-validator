"""Invariant checks for a executed deterministic scenario."""

from __future__ import annotations

from typing import Any

from .models import Violation
from .scenarios import ScenarioRun


def _memory_limit_violations(run: ScenarioRun) -> list[Violation]:
    violations: list[Violation] = []
    for section_name, metrics in run.coordinator.memory_report().items():
        if section_name == "limits" or not isinstance(metrics, dict):
            continue
        max_bytes = int(metrics.get("max_bytes", 0))
        peak_bytes = int(metrics.get("peak_bytes", 0))
        if peak_bytes > max_bytes:
            violations.append(
                Violation(
                    "memory-byte-limit",
                    f"{section_name} exceeded its byte cap",
                    evidence={"metrics": metrics},
                )
            )

        if "max_entries" in metrics:
            peak_count = int(metrics.get("peak_entries", 0))
            max_count = int(metrics["max_entries"])
            count_name = "entries"
        elif "max_items" in metrics:
            peak_count = int(metrics.get("peak_items", 0))
            max_count = int(metrics["max_items"])
            count_name = "items"
        elif "max_records" in metrics:
            peak_count = int(metrics.get("peak_records", 0))
            max_count = int(metrics["max_records"])
            count_name = "records"
        else:
            continue

        if peak_count > max_count:
            violations.append(
                Violation(
                    "memory-entry-limit",
                    f"{section_name} exceeded its {count_name} cap",
                    evidence={"metrics": metrics},
                )
            )
        if int(metrics.get("rejected", 0)) > 0:
            violations.append(
                Violation(
                    "memory-capacity-rejected",
                    f"{section_name} rejected writes under its real limit",
                    evidence={"metrics": metrics},
                )
            )
    return violations


def _pin_map(run: ScenarioRun) -> dict[str, dict[str, Any]]:
    pins: dict[str, dict[str, Any]] = {}
    for entry in run.coordinator.journal.entries:
        if entry.get("kind") == "operation.started":
            operation = entry["operation"]
            pins[operation["op_id"]] = {
                "generation_id": entry.get("pinned_generation_id"),
                "process_token": operation.get("process_token"),
                "started_at_ms": operation.get("started_at_ms"),
            }
    return pins


def _check_primary_fences(run: ScenarioRun, violations: list[Violation]) -> None:
    ledger = run.coordinator.ledger
    old_reuse = ledger.get_by_op("op-pid-reuse-old-003")
    new_reuse = ledger.get_by_op("op-pid-reuse-new-005")
    if old_reuse is None or new_reuse is None:
        violations.append(Violation("pid-reuse-missing-record", "PID reuse records are missing"))
    else:
        if not (
            old_reuse.pid == 2001
            and old_reuse.incarnation == 1
            and old_reuse.pid_namespace == "pidns-old"
            and old_reuse.mount_namespace == "mnt-old"
        ):
            violations.append(
                Violation("pid-reuse-old-identity", "old PID record has wrong incarnation/namespace")
            )
        if not (
            new_reuse.pid == 2001
            and new_reuse.incarnation == 2
            and new_reuse.pid_namespace == "pidns-new"
            and new_reuse.mount_namespace == "mnt-new"
        ):
            violations.append(
                Violation("pid-reuse-new-identity", "reused PID record crossed to old namespace")
            )
        if old_reuse.event_uid.split(":audit-seq-")[-1] != "7" or new_reuse.event_uid.split(":audit-seq-")[-1] != "7":
            violations.append(Violation("event-id-reuse-scenario", "reused event sequence was not preserved"))
        if old_reuse.event_uid == new_reuse.event_uid:
            violations.append(Violation("event-uid-collision", "reused event IDs collapsed across worker epochs"))
        if old_reuse.process_token == new_reuse.process_token:
            violations.append(Violation("process-token-collision", "PID incarnation tokens collided"))

    if ledger.get_by_op("op-bypass-004") is not None:
        violations.append(Violation("bypass-recorded", "bypassed operation must be blocked before audit output"))
    if len(run.blocked_bypasses) != 1:
        violations.append(Violation("bypass-block-count", "primary scenario expected one blocked bypass"))

    rollbacks = list(run.coordinator.rollbacks.values())
    if len(rollbacks) != 1:
        violations.append(Violation("rollback-count", "primary scenario expected one rollback record"))
        return
    rollback = rollbacks[0]
    active = run.coordinator.rules.active()
    if active.generation_id != rollback.restored_generation_id:
        violations.append(Violation("rollback-active-generation", "rollback did not install its restored generation"))
    if active.content_hash != run.coordinator.rules.get(rollback.target_snapshot_generation_id).content_hash:
        violations.append(Violation("rollback-rule-hash", "restored rules do not match target snapshot"))
    if "rule-revoked-debug-mount-v2" in active.rule_ids:
        violations.append(Violation("revoked-rule-reactivated", "deleted v2 rule is active after rollback"))

    after_rollback = ledger.get_by_op("op-after-rollback-007")
    if after_rollback is None:
        violations.append(Violation("post-rollback-record-missing", "post-rollback operation was not audited"))
    elif after_rollback.generation_id != rollback.restored_generation_id:
        violations.append(Violation("post-rollback-generation", "post-rollback op used a revoked generation"))
    elif after_rollback.matched_rule_id != "rule-mount-all-v1":
        violations.append(Violation("post-rollback-rule-selection", "post-rollback op did not use restored G1 rule"))

    pinned_g2_debug = ledger.get_by_op("op-g2-debug-008")
    if pinned_g2_debug is None:
        violations.append(Violation("inflight-g2-record-missing", "G2 operation in flight at rollback was lost"))
    elif pinned_g2_debug.generation_id != rollback.source_generation_id:
        violations.append(Violation("rollback-pin-break", "operation admitted before rollback changed generation"))
    elif pinned_g2_debug.matched_rule_id != "rule-revoked-debug-mount-v2":
        violations.append(Violation("pinned-rule-evaluation", "pinned G2 rule was not used for its complete operation"))

    pinned_g2_overlay = ledger.get_by_op("op-g2-overlay-006")
    if pinned_g2_overlay is None or pinned_g2_overlay.generation_id != 2:
        violations.append(Violation("long-inflight-pin-break", "long G2 mount did not remain pinned to G2"))

    restart_count = sum(
        1 for entry in run.coordinator.journal.entries if entry.get("kind") == "worker.restarted"
    )
    if restart_count < 1 or run.coordinator.worker_incarnation < 2:
        violations.append(Violation("worker-restart-trace", "worker restart was not traceable"))


def check_run(run: ScenarioRun) -> list[Violation]:
    coordinator = run.coordinator
    script = run.script
    violations: list[Violation] = []
    pins = _pin_map(run)

    if len(run.blocked_bypasses) != script.expected_blocked_bypasses:
        violations.append(
            Violation(
                "blocked-bypass-count",
                f"expected {script.expected_blocked_bypasses} blocked bypasses, "
                f"got {len(run.blocked_bypasses)}",
            )
        )

    if len(coordinator.ledger) != script.expected_admitted_operations:
        violations.append(
            Violation(
                "audit-count",
                f"expected {script.expected_admitted_operations} final records, "
                f"got {len(coordinator.ledger)}",
                evidence={"counters": dict(coordinator.counters)},
            )
        )

    if len(coordinator.active) != 0:
        violations.append(Violation("active-operations-left", "some admitted operations were not finalized"))
    if len(coordinator.pending) != 0:
        violations.append(Violation("pending-events-left", "pending event queue was not drained"))

    for record in coordinator.ledger.records:
        pin = pins.get(record.op_id)
        if pin is None:
            violations.append(Violation("missing-operation-pin", f"no start pin for {record.op_id}"))
            continue
        if record.generation_id != pin["generation_id"]:
            violations.append(
                Violation(
                    "generation-pin-mismatch",
                    f"{record.op_id} record used G{record.generation_id}, "
                    f"but start pinned G{pin['generation_id']}",
                    evidence={"record": record.to_dict()},
                )
            )
        try:
            generation = coordinator.rules.get(record.generation_id)
        except KeyError:
            violations.append(Violation("missing-generation", f"generation {record.generation_id} is absent"))
            continue
        if record.generation_hash != generation.content_hash:
            violations.append(Violation("generation-hash-mismatch", f"hash mismatch for G{record.generation_id}"))
        if pin["process_token"] and record.process_token != pin["process_token"]:
            violations.append(Violation("process-token-mismatch", f"record crossed process token for {record.op_id}"))

    event_uids = [record.event_uid for record in coordinator.ledger.records]
    if len(event_uids) != len(set(event_uids)):
        violations.append(Violation("duplicate-event-uid", "two final records share a unique worker event UID"))

    for op_id in script.expected_unaffected_op_ids:
        if coordinator.ledger.get_by_op(op_id) is None:
            violations.append(Violation("unaffected-process-missing", f"unaffected operation {op_id} was not audited"))

    for barrier in coordinator.barriers:
        if barrier.status != "converged" or barrier.latency_ms is None:
            violations.append(
                Violation("switch-not-converged", f"{barrier.barrier_id} did not converge",
                          evidence=barrier.to_dict())
            )
        elif barrier.latency_ms > script.convergence_budget_ms:
            violations.append(
                Violation(
                    "convergence-budget",
                    f"{barrier.barrier_id} took {barrier.latency_ms}ms > "
                    f"{script.convergence_budget_ms}ms",
                    evidence=barrier.to_dict(),
                )
            )

    violations.extend(_memory_limit_violations(run))

    if script.scenario_id == "primary-reload-mount-restart-rollback":
        _check_primary_fences(run, violations)

    return violations
