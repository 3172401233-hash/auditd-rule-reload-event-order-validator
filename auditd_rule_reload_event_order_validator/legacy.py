"""Deterministic negative control reproducing the unsafe reload behavior."""

from __future__ import annotations

from typing import Any


def _record(
    record_id: str,
    op_id: str,
    event_id: str,
    generation_id: int,
    pid: int,
    incarnation: int,
    pid_namespace: str,
    matched_rule_id: str,
    recorded_at_ms: int,
    operation_started_at_ms: int | None = None,
) -> dict[str, Any]:
    return {
        "record_id": record_id,
        "op_id": op_id,
        "event_id": event_id,
        "generation_id": generation_id,
        "pid": pid,
        "incarnation": incarnation,
        "pid_namespace": pid_namespace,
        "mount_namespace": pid_namespace.replace("pidns", "mnt"),
        "matched_rule_id": matched_rule_id,
        "recorded_at_ms": recorded_at_ms,
        "operation_started_at_ms": operation_started_at_ms,
        "verdict": "recorded",
    }


def detect_legacy_violations(report: dict[str, Any]) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []

    by_op: dict[str, list[dict[str, Any]]] = {}
    for record in report["records"]:
        by_op.setdefault(record["op_id"], []).append(record)
    for op_id, records in by_op.items():
        if len(records) > 1:
            generations = sorted({item["generation_id"] for item in records})
            findings.append(
                {
                    "code": "duplicate-operation-record",
                    "message": f"operation {op_id} produced {len(records)} records under generations {generations}",
                    "evidence": {"op_id": op_id, "record_ids": [item["record_id"] for item in records]},
                }
            )

    final_event = report["event_results"].get("audit-seq-7")
    new_record = next(
        (item for item in report["records"] if item["op_id"] == "op-pid-reuse-new-005"),
        None,
    )
    if (
        final_event is not None
        and new_record is not None
        and final_event.get("incarnation") == 1
        and new_record.get("incarnation") == 2
    ):
        findings.append(
            {
                "code": "event-id-reuse-cross-process-write",
                "message": "reused audit event id 7 ended with the old PID incarnation result",
                "evidence": {"final_event_result": final_event, "new_record": new_record},
            }
        )

    process_2001 = report["process_map"].get(2001)
    if process_2001 is not None and process_2001.get("incarnation") == 2:
        findings.append(
            {
                "code": "pid-map-reuse-overwrite",
                "message": "process map keyed only by PID overwrote incarnation 1 identity",
                "evidence": {"process_map_entry": process_2001},
            }
        )

    for bypass in report["bypassed"]:
        if bypass.get("privileged_completed") and bypass.get("audited_records", 0) == 0:
            findings.append(
                {
                    "code": "privileged-operation-bypassed-audit",
                    "message": f"process {bypass['pid']} completed privileged op {bypass['op_id']} without audit",
                    "evidence": bypass,
                }
            )

    rollback_at = report["rollback_records"][0]["requested_at_ms"]
    revoked = set(report["rollback_records"][0]["revoked_rule_ids"])
    for record in report["records"]:
        started = record.get("operation_started_at_ms")
        if (
            record["recorded_at_ms"] >= rollback_at
            and record["matched_rule_id"] in revoked
            and started is not None
            and started >= rollback_at
        ):
            findings.append(
                {
                    "code": "revoked-rule-reapplied-after-rollback",
                    "message": f"post-rollback op {record['op_id']} used revoked {record['matched_rule_id']}",
                    "evidence": record,
                }
            )

    if all(limit is None for limit in report["memory_limits"].values()):
        findings.append(
            {
                "code": "missing-memory-bounds",
                "message": "rule table, pending events, process map and rollback records have no hard limits",
                "evidence": report["memory_limits"],
            }
        )

    return findings


def run_legacy_negative_control() -> dict[str, Any]:
    """Run the same dangerous interleaving against an unsafe implementation."""

    records: list[dict[str, Any]] = [
        _record(
            "legacy-rec-old-g1",
            "op-pid-reuse-old-003",
            "audit-seq-7",
            1,
            2001,
            1,
            "pidns-old",
            "rule-mount-all-v1",
            120,
            operation_started_at_ms=30,
        ),
        _record(
            "legacy-rec-old-g2-duplicate",
            "op-pid-reuse-old-003",
            "audit-seq-7",
            2,
            2001,
            1,
            "pidns-old",
            "rule-mount-all-v2",
            120,
            operation_started_at_ms=30,
        ),
        _record(
            "legacy-rec-new-pid",
            "op-pid-reuse-new-005",
            "audit-seq-7",
            2,
            2001,
            2,
            "pidns-new",
            "rule-mount-all-v2",
            210,
            operation_started_at_ms=190,
        ),
        _record(
            "legacy-rec-g2-debug-inflight",
            "op-g2-debug-008",
            "audit-seq-208",
            2,
            1003,
            1,
            "pidns-container-b",
            "rule-revoked-debug-mount-v2",
            420,
            operation_started_at_ms=260,
        ),
        _record(
            "legacy-rec-revoked-after-rollback",
            "op-after-rollback-007",
            "audit-seq-107",
            2,
            4101,
            1,
            "pidns-host",
            "rule-revoked-debug-mount-v2",
            380,
            operation_started_at_ms=340,
        ),
    ]

    event_results: dict[str, dict[str, Any]] = {
        "audit-seq-7": {
            "event_id": "audit-seq-7",
            "op_id": "op-pid-reuse-new-005",
            "pid": 2001,
            "incarnation": 2,
            "written_at_ms": 210,
        }
    }
    # A delayed old worker result is keyed only by the reused event sequence.
    event_results["audit-seq-7"] = {
        "event_id": "audit-seq-7",
        "op_id": "op-pid-reuse-old-003",
        "pid": 2001,
        "incarnation": 1,
        "written_at_ms": 220,
        "overwrote_previous": True,
    }

    process_map: dict[int, dict[str, Any]] = {
        2001: {
            "pid": 2001,
            "incarnation": 2,
            "pid_namespace": "pidns-new",
            "mount_namespace": "mnt-new",
        }
    }
    bypassed = [
        {
            "op_id": "op-bypass-004",
            "pid": 3001,
            "incarnation": 1,
            "audit_enabled": False,
            "privileged_completed": True,
            "audited_records": 0,
            "at_ms": 160,
        }
    ]
    rollback_records = [
        {
            "rollback_id": "rb-0001",
            "requested_at_ms": 300,
            "source_generation_id": 2,
            "restored_generation_id": 3,
            "target_snapshot_generation_id": 1,
            "revoked_rule_ids": ["rule-revoked-debug-mount-v2"],
        }
    ]
    memory_limits = {
        "rule_table": None,
        "pending_events": None,
        "process_map": None,
        "rollback_records": None,
    }

    report = {
        "scenario_id": "legacy-unsafe-interleaving",
        "seed": 7,
        "records": records,
        "event_results": event_results,
        "process_map": process_map,
        "bypassed": bypassed,
        "rollback_records": rollback_records,
        "memory_limits": memory_limits,
    }
    report["violations"] = detect_legacy_violations(report)
    return report
