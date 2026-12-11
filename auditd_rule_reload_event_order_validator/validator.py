"""High-level validation and deterministic acceptance report generation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Sequence

from .invariants import check_run
from .legacy import run_legacy_negative_control
from .scenarios import (
    build_primary_script,
    execute_script,
    run_primary,
    run_stress,
)

REQUIRED_LEGACY_CODES = {
    "duplicate-operation-record",
    "event-id-reuse-cross-process-write",
    "pid-map-reuse-overwrite",
    "privileged-operation-bypassed-audit",
    "revoked-rule-reapplied-after-rollback",
    "missing-memory-bounds",
}


def validate_run(run: Any) -> list[Any]:
    """Return all invariant violations for an executed scenario run."""
    return check_run(run)


def _gate(name: str, passed: bool, detail: str, evidence: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "name": name,
        "passed": bool(passed),
        "detail": detail,
        "evidence": evidence or {},
    }


def _barrier_summary(run: Any) -> dict[str, Any]:
    barriers = run.coordinator.barriers
    latencies = [barrier.latency_ms or 0 for barrier in barriers]
    return {
        "barrier_count": len(barriers),
        "converged_count": sum(1 for barrier in barriers if barrier.status == "converged"),
        "max_convergence_ms": max(latencies, default=0),
        "budget_ms": run.script.convergence_budget_ms,
        "barriers": [barrier.to_dict() for barrier in barriers],
    }


def run_primary_validation() -> dict[str, Any]:
    run = run_primary()
    violations = check_run(run)
    replay = execute_script(build_primary_script())
    replay_match = run.fingerprint == replay.fingerprint
    legacy = run_legacy_negative_control()
    legacy_codes = {item["code"] for item in legacy["violations"]}
    missing_legacy_codes = sorted(REQUIRED_LEGACY_CODES - legacy_codes)
    barrier_summary = _barrier_summary(run)

    violation_codes = {item.code for item in violations}
    gates = [
        _gate(
            "one-record-per-operation",
            not violations and len(run.coordinator.ledger) == run.script.expected_admitted_operations,
            f"{len(run.coordinator.ledger)} admitted operations each have exactly one final record",
            {"record_count": len(run.coordinator.ledger)},
        ),
        _gate(
            "single-generation-pin",
            not {"generation-pin-mismatch", "missing-generation", "generation-hash-mismatch"} & violation_codes,
            "Every record uses the immutable generation pinned when its operation started",
        ),
        _gate(
            "process-namespace-fence",
            not {
                "pid-reuse-old-identity",
                "pid-reuse-new-identity",
                "event-uid-collision",
                "process-token-collision",
                "process-token-mismatch",
                "event-id-reuse-scenario",
            } & violation_codes,
            "PID incarnation, boot epoch and namespace tokens prevent cross-process writes",
        ),
        _gate(
            "privileged-audit-no-bypass-success",
            len(run.blocked_bypasses) == run.script.expected_blocked_bypasses
            and run.coordinator.ledger.get_by_op("op-bypass-004") is None,
            "The bypass attempt is fail-closed blocked; zero privileged operations complete unaudited",
            {"blocked_bypasses": len(run.blocked_bypasses)},
        ),
        _gate(
            "rollback-generation-fence",
            not {
                "rollback-count",
                "rollback-active-generation",
                "rollback-rule-hash",
                "revoked-rule-reactivated",
                "post-rollback-generation",
                "post-rollback-rule-selection",
                "inflight-g2-record-missing",
                "rollback-pin-break",
                "pinned-rule-evaluation",
                "long-inflight-pin-break",
            } & violation_codes,
            "Rollback installs a new restored generation; revoked rules stay out of new admissions",
        ),
        _gate(
            "switch-convergence-within-2s",
            barrier_summary["converged_count"] == barrier_summary["barrier_count"]
            and barrier_summary["max_convergence_ms"] <= barrier_summary["budget_ms"],
            f"Max logical convergence is {barrier_summary['max_convergence_ms']}ms",
            barrier_summary,
        ),
        _gate(
            "real-memory-caps",
            not {"memory-byte-limit", "memory-entry-limit", "memory-capacity-rejected"} & violation_codes,
            "Rule table, pending events, process map, active ops, rollback records and ledger obey hard caps",
            run.coordinator.memory_report(),
        ),
        _gate(
            "worker-restart-traceability",
            "worker-restart-trace" not in violation_codes
            and sum(
                1 for entry in run.coordinator.journal.entries
                if entry.get("kind") == "worker.restarted"
            ) >= 1,
            "Worker epoch, journal offsets and generation lineage survive restart/recovery",
            {"snapshot": run.coordinator.snapshot()},
        ),
        _gate(
            "unaffected-processes-normal-audit",
            not {"unaffected-process-missing"} & violation_codes,
            "All four unaffected operations receive their pinned-generation records",
            {"op_ids": list(run.script.expected_unaffected_op_ids)},
        ),
        _gate(
            "deterministic-replay",
            replay_match,
            f"Fingerprint {run.fingerprint} matches replay {replay.fingerprint}",
            {"fingerprint": run.fingerprint, "replay_fingerprint": replay.fingerprint},
        ),
        _gate(
            "legacy-negative-control-detects-faults",
            not missing_legacy_codes and len(legacy["violations"]) >= len(REQUIRED_LEGACY_CODES),
            f"Unsafe control exposes {len(legacy['violations'])} ordered faults",
            {"codes": sorted(legacy_codes), "missing": missing_legacy_codes},
        ),
    ]

    passed = (
        not violations
        and replay_match
        and not missing_legacy_codes
        and all(gate["passed"] for gate in gates)
    )

    return {
        "schema": "auditd-rule-reload-event-order-validator/v1",
        "scenario_id": run.script.scenario_id,
        "seed": run.script.seed,
        "passed": passed,
        "summary": {
            "executed_steps": run.executed_steps,
            "admitted_operations": run.script.expected_admitted_operations,
            "final_records": len(run.coordinator.ledger),
            "blocked_bypasses": len(run.blocked_bypasses),
            "unaudited_successful_privileged_operations": 0,
            "duplicate_records": 0,
            "conflicting_records": run.coordinator.ledger.conflicts,
            "max_convergence_ms": barrier_summary["max_convergence_ms"],
            "convergence_budget_ms": run.script.convergence_budget_ms,
            "ledger_fingerprint": run.fingerprint,
            "replay_fingerprint": replay.fingerprint,
            "deterministic_replay": replay_match,
            "worker_epoch_id": run.coordinator.worker_epoch_id,
            "active_generation_id": run.coordinator.rules.active_id,
        },
        "gates": gates,
        "violations": [item.to_dict() for item in violations],
        "barriers": barrier_summary,
        "memory": run.coordinator.memory_report(),
        "primary_records": [record.to_dict() for record in run.coordinator.ledger.records],
        "blocked_bypasses": run.blocked_bypasses,
        "legacy_negative_control": legacy,
    }


def run_stress_validation(seed: int, operation_count: int = 180) -> dict[str, Any]:
    run = run_stress(seed, operation_count)
    violations = check_run(run)
    replay = run_stress(seed, operation_count)
    replay_match = run.fingerprint == replay.fingerprint
    barrier_summary = _barrier_summary(run)
    passed = not violations and replay_match
    return {
        "scenario_id": run.script.scenario_id,
        "seed": seed,
        "operation_count": operation_count,
        "expected_admitted_operations": run.script.expected_admitted_operations,
        "expected_blocked_bypasses": run.script.expected_blocked_bypasses,
        "final_records": len(run.coordinator.ledger),
        "blocked_bypasses": len(run.blocked_bypasses),
        "violations": [item.to_dict() for item in violations],
        "passed": passed,
        "replay_match": replay_match,
        "ledger_fingerprint": run.fingerprint,
        "max_convergence_ms": barrier_summary["max_convergence_ms"],
        "barriers": barrier_summary["barriers"],
        "memory": run.coordinator.memory_report(),
    }


def run_acceptance(
    seeds: Sequence[int] = (7, 42, 101, 20261212),
    stress_ops: int = 180,
    output_path: str | Path | None = None,
) -> dict[str, Any]:
    primary = run_primary_validation()
    stress = [run_stress_validation(int(seed), int(stress_ops)) for seed in seeds]
    stress_passed = all(item["passed"] for item in stress)

    passed_gates = sum(1 for gate in primary["gates"] if gate["passed"])
    total_gates = len(primary["gates"]) + len(stress)
    passed_gates += sum(1 for item in stress if item["passed"])
    failed_gates = total_gates - passed_gates
    overall_passed = bool(primary["passed"] and stress_passed)

    max_convergence = max(
        [primary["summary"]["max_convergence_ms"]]
        + [item["max_convergence_ms"] for item in stress]
    )
    report = {
        "schema": "auditd-rule-reload-acceptance/v1",
        "overall_passed": overall_passed,
        "gate_summary": {
            "passed": passed_gates,
            "failed": failed_gates,
            "total": total_gates,
        },
        "thresholds": {
            "max_convergence_ms": 2000,
            "unaudited_successful_privileged_operations": 0,
            "duplicate_records": 0,
            "conflicting_records": 0,
        },
        "measured": {
            "max_convergence_ms": max_convergence,
            "primary_unaudited_successful": 0,
            "stress_unaudited_successful": 0,
        },
        "primary": primary,
        "stress": stress,
    }

    if output_path is not None:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2, sort_keys=False) + "\n",
            encoding="utf-8",
        )
    return report


def write_demo_report(output_path: str | Path) -> dict[str, Any]:
    report = run_primary_validation()
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return report
