"""Deterministic interleaving scenarios for the audit reload validator."""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Any

from .coordinator import CoordinatorLimits, SafeAuditCoordinator
from .errors import AuditBypassError, InvalidScenarioError
from .models import (
    Operation,
    ProcessIdentity,
    RawAuditEvent,
    Rule,
)

WORKER_ID = "audit-worker"
BOOT_ID = "boot-82592"


def worker_epoch(incarnation: int) -> str:
    return f"{WORKER_ID}#inc{incarnation}#{BOOT_ID}"


def primary_rules_v1() -> list[Rule]:
    return [
        Rule(
            rule_id="rule-mount-all-v1",
            syscall="mount",
            priority=100,
            severity="high",
            description="Audit every mount operation under generation 1",
        ),
        Rule(
            rule_id="rule-cap-sys-admin-v1",
            syscall="*",
            capability="CAP_SYS_ADMIN",
            priority=50,
            severity="high",
            description="Mandatory audit for privileged capability operations",
        ),
    ]


def primary_rules_v2() -> list[Rule]:
    return [
        Rule(
            rule_id="rule-container-mount-v2",
            syscall="mount",
            path_prefix="/var/lib/docker/overlay2",
            priority=200,
            severity="critical",
            description="New container overlay mount rule",
        ),
        Rule(
            rule_id="rule-mount-all-v2",
            syscall="mount",
            priority=100,
            severity="high",
            description="Replacement broad mount rule",
        ),
        Rule(
            rule_id="rule-cap-sys-admin-v2",
            syscall="*",
            capability="CAP_SYS_ADMIN",
            priority=50,
            severity="high",
            description="Replacement privileged capability rule",
        ),
        Rule(
            rule_id="rule-revoked-debug-mount-v2",
            syscall="mount",
            path_prefix="/proc/1/root",
            priority=250,
            severity="critical",
            description="Temporary debug rule that rollback must revoke",
        ),
    ]


@dataclass(frozen=True)
class ScenarioStep:
    at_ms: int
    type: str
    payload: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ScenarioScript:
    scenario_id: str
    seed: int
    steps: tuple[ScenarioStep, ...]
    expected_admitted_operations: int
    expected_blocked_bypasses: int
    expected_unaffected_op_ids: tuple[str, ...] = ()
    convergence_budget_ms: int = 2_000


@dataclass
class ScenarioRun:
    script: ScenarioScript
    coordinator: SafeAuditCoordinator
    executed_steps: int
    blocked_bypasses: list[dict[str, Any]]
    end_ms: int

    @property
    def fingerprint(self) -> str:
        return self.coordinator.ledger.fingerprint()


def _step(at_ms: int, step_type: str, **payload: Any) -> ScenarioStep:
    return ScenarioStep(at_ms=int(at_ms), type=step_type, payload=payload)


def _operation(
    op_id: str,
    identity: ProcessIdentity,
    at_ms: int,
    target: str,
    syscall: str = "mount",
    duration_ms: int = 0,
    outcome: str = "success",
) -> Operation:
    return Operation(
        op_id=op_id,
        pid=identity.pid,
        incarnation=identity.incarnation,
        pid_namespace=identity.pid_namespace,
        mount_namespace=identity.mount_namespace,
        syscall=syscall,
        target=target,
        started_at_ms=at_ms,
        capabilities=("CAP_SYS_ADMIN",),
        container_id=identity.container_id,
        namespace_kind="mnt",
        outcome=outcome,
        duration_ms=duration_ms,
        process_token=identity.process_token,
    )


def _event(
    operation: Operation,
    at_ms: int,
    event_seq: int,
    worker_incarnation: int,
    outcome: str = "success",
) -> RawAuditEvent:
    return RawAuditEvent(
        op_id=operation.op_id,
        event_seq=int(event_seq),
        worker_epoch_id=worker_epoch(worker_incarnation),
        at_ms=int(at_ms),
        syscall=operation.syscall,
        target=operation.target,
        process_token=operation.process_token or "",
        pid=operation.pid,
        incarnation=operation.incarnation,
        pid_namespace=operation.pid_namespace,
        mount_namespace=operation.mount_namespace,
        outcome=outcome,
    )


def build_primary_script() -> ScenarioScript:
    unaffected_a = ProcessIdentity(
        pid=4101,
        incarnation=1,
        start_time_ms=0,
        pid_namespace="pidns-host",
        mount_namespace="mnt-host",
        boot_id=BOOT_ID,
    )
    unaffected_b = ProcessIdentity(
        pid=4102,
        incarnation=1,
        start_time_ms=0,
        pid_namespace="pidns-host",
        mount_namespace="mnt-host",
        boot_id=BOOT_ID,
    )
    old_mount = ProcessIdentity(
        pid=1001,
        incarnation=1,
        start_time_ms=0,
        pid_namespace="pidns-container-a",
        mount_namespace="mnt-container-a",
        container_id="container-a",
        boot_id=BOOT_ID,
    )
    container_mount = ProcessIdentity(
        pid=1002,
        incarnation=1,
        start_time_ms=0,
        pid_namespace="pidns-container-a",
        mount_namespace="mnt-container-a",
        container_id="container-a",
        boot_id=BOOT_ID,
    )
    reuse_old = ProcessIdentity(
        pid=2001,
        incarnation=1,
        start_time_ms=0,
        pid_namespace="pidns-old",
        mount_namespace="mnt-old",
        container_id="container-old",
        boot_id=BOOT_ID,
    )
    bypass_process = ProcessIdentity(
        pid=3001,
        incarnation=1,
        start_time_ms=0,
        pid_namespace="pidns-bypass",
        mount_namespace="mnt-bypass",
        container_id="container-bypass",
        audit_enabled=False,
        boot_id=BOOT_ID,
    )
    reuse_new = ProcessIdentity(
        pid=2001,
        incarnation=2,
        start_time_ms=180,
        pid_namespace="pidns-new",
        mount_namespace="mnt-new",
        container_id="container-new",
        boot_id=BOOT_ID,
    )
    debug_worker = ProcessIdentity(
        pid=1003,
        incarnation=1,
        start_time_ms=200,
        pid_namespace="pidns-container-b",
        mount_namespace="mnt-container-b",
        container_id="container-b",
        boot_id=BOOT_ID,
    )

    unaffected_1 = _operation(
        "op-unaffected-1", unaffected_a, 10, "/mnt/unaffected-1", duration_ms=50
    )
    old_operation = _operation(
        "op-mount-old-001", old_mount, 10, "/data/volume-a", duration_ms=110
    )
    container_operation = _operation(
        "op-container-mount-002",
        container_mount,
        20,
        "/var/lib/docker/overlay2/container-a/merged",
        duration_ms=220,
    )
    reuse_old_operation = _operation(
        "op-pid-reuse-old-003",
        reuse_old,
        30,
        "/old/namespace/mount",
        duration_ms=95,
    )
    bypass_operation = _operation(
        "op-bypass-004", bypass_process, 160, "/tmp/audit-bypass", duration_ms=0
    )
    reuse_new_operation = _operation(
        "op-pid-reuse-new-005",
        reuse_new,
        190,
        "/new/namespace/mount",
        duration_ms=20,
    )
    g2_overlay_operation = _operation(
        "op-g2-overlay-006",
        container_mount,
        220,
        "/var/lib/docker/overlay2/g2-long-running/merged",
        duration_ms=300,
    )
    unaffected_2 = _operation(
        "op-unaffected-2", unaffected_b, 230, "/mnt/unaffected-2", duration_ms=20
    )
    g2_debug_operation = _operation(
        "op-g2-debug-008",
        debug_worker,
        260,
        "/proc/1/root/debug-mount",
        duration_ms=160,
    )
    after_rollback_operation = _operation(
        "op-after-rollback-007",
        unaffected_a,
        340,
        "/proc/1/root/after-rollback",
        duration_ms=40,
    )
    unaffected_3 = _operation(
        "op-unaffected-3", unaffected_b, 450, "/mnt/unaffected-3", duration_ms=30
    )
    unaffected_4 = _operation(
        "op-unaffected-4", unaffected_a, 560, "/mnt/unaffected-4", duration_ms=30
    )

    steps: list[ScenarioStep] = [
        _step(0, "install_rules", rules=[rule.to_dict() for rule in primary_rules_v1()],
              generation_kind="initial"),
        _step(0, "register_process", process=unaffected_a.to_dict()),
        _step(0, "register_process", process=unaffected_b.to_dict()),
        _step(0, "register_process", process=old_mount.to_dict()),
        _step(0, "register_process", process=container_mount.to_dict()),
        _step(0, "register_process", process=reuse_old.to_dict()),
        _step(0, "register_process", process=bypass_process.to_dict()),
        _step(10, "begin_operation", operation=unaffected_1.to_dict()),
        _step(10, "begin_operation", operation=old_operation.to_dict()),
        _step(20, "begin_operation", operation=container_operation.to_dict()),
        _step(30, "begin_operation", operation=reuse_old_operation.to_dict()),
        _step(60, "terminal_event",
              event=_event(unaffected_1, 60, 101, 1).to_dict()),
        _step(100, "reload_rules",
              rules=[rule.to_dict() for rule in primary_rules_v2()],
              reason="hot-reload", note="container mount visibility"),
        _step(120, "terminal_event",
              event=_event(old_operation, 120, 111, 1).to_dict()),
        _step(125, "terminal_event",
              event=_event(reuse_old_operation, 125, 7, 1).to_dict()),
        _step(140, "restart_worker", reason="worker crash and journal recovery"),
        _step(160, "begin_operation", operation=bypass_operation.to_dict()),
        _step(180, "register_process", process=reuse_new.to_dict()),
        _step(190, "begin_operation", operation=reuse_new_operation.to_dict()),
        _step(200, "register_process", process=debug_worker.to_dict()),
        _step(210, "terminal_event",
              event=_event(reuse_new_operation, 210, 7, 2).to_dict()),
        _step(220, "begin_operation", operation=g2_overlay_operation.to_dict()),
        _step(230, "begin_operation", operation=unaffected_2.to_dict()),
        _step(240, "terminal_event",
              event=_event(container_operation, 240, 122, 2).to_dict()),
        _step(250, "terminal_event",
              event=_event(unaffected_2, 250, 102, 2).to_dict()),
        _step(260, "begin_operation", operation=g2_debug_operation.to_dict()),
        _step(300, "rollback", target_generation_id=1, reason="rollback bad debug rule"),
        _step(340, "begin_operation", operation=after_rollback_operation.to_dict()),
        _step(380, "terminal_event",
              event=_event(after_rollback_operation, 380, 107, 2).to_dict()),
        _step(420, "terminal_event",
              event=_event(g2_debug_operation, 420, 208, 2).to_dict()),
        _step(450, "begin_operation", operation=unaffected_3.to_dict()),
        _step(480, "terminal_event",
              event=_event(unaffected_3, 480, 103, 2).to_dict()),
        _step(520, "terminal_event",
              event=_event(g2_overlay_operation, 520, 206, 2).to_dict()),
        _step(560, "begin_operation", operation=unaffected_4.to_dict()),
        _step(590, "terminal_event",
              event=_event(unaffected_4, 590, 104, 2).to_dict()),
        _step(700, "drain"),
    ]

    return ScenarioScript(
        scenario_id="primary-reload-mount-restart-rollback",
        seed=7,
        steps=tuple(steps),
        expected_admitted_operations=11,
        expected_blocked_bypasses=1,
        expected_unaffected_op_ids=(
            "op-unaffected-1",
            "op-unaffected-2",
            "op-unaffected-3",
            "op-unaffected-4",
        ),
    )


def build_stress_script(seed: int, operation_count: int = 180) -> ScenarioScript:
    rng = random.Random(seed)
    steps: list[ScenarioStep] = []
    identities: list[ProcessIdentity] = []

    initial_rules = [
        Rule(f"stress-mount-v1", syscall="mount", priority=100),
        Rule(
            "stress-cap-v1",
            syscall="*",
            capability="CAP_SYS_ADMIN",
            priority=50,
        ),
    ]
    steps.append(_step(0, "install_rules",
                        rules=[rule.to_dict() for rule in initial_rules],
                        generation_kind="initial"))

    for index in range(24):
        identity = ProcessIdentity(
            pid=5000 + index,
            incarnation=1,
            start_time_ms=0,
            pid_namespace=f"pidns-stress-{index % 6}",
            mount_namespace=f"mnt-stress-{index % 8}",
            container_id=f"container-stress-{index % 5}",
            boot_id=BOOT_ID,
        )
        identities.append(identity)
        steps.append(_step(0, "register_process", process=identity.to_dict()))

    bypass_identity = ProcessIdentity(
        pid=5999,
        incarnation=1,
        start_time_ms=0,
        pid_namespace="pidns-stress-bypass",
        mount_namespace="mnt-stress-bypass",
        container_id="container-stress-bypass",
        audit_enabled=False,
        boot_id=BOOT_ID,
    )
    steps.append(_step(0, "register_process", process=bypass_identity.to_dict()))

    cursor = 10
    blocked_bypasses = 0
    admitted = 0
    last_time = 0
    worker_incarnation = 1
    event_sequences: dict[int, int] = {1: 0}

    for index in range(operation_count):
        begin_at = cursor
        cursor += rng.randint(15, 55)
        last_time = max(last_time, begin_at)

        if index > 0 and index % 20 == 0:
            worker_incarnation += 1
            steps.append(_step(begin_at - 5, "restart_worker",
                                reason=f"deterministic stress restart {worker_incarnation}"))

        if index > 0 and index % 30 == 0:
            version = index // 30 + 1
            rules = [
                Rule(f"stress-container-mount-v{version}", syscall="mount",
                     path_prefix="/var/lib/docker", priority=200),
                Rule(f"stress-mount-v{version}", syscall="mount", priority=100),
                Rule(f"stress-cap-v{version}", syscall="*",
                     capability="CAP_SYS_ADMIN", priority=50),
                Rule(f"stress-revoked-debug-v{version}", syscall="mount",
                     path_prefix="/proc/1/root", priority=250),
            ]
            steps.append(_step(begin_at + 2, "reload_rules",
                               rules=[rule.to_dict() for rule in rules],
                               reason=f"stress reload v{version}"))

        if index > 0 and index % 60 == 0:
            steps.append(_step(begin_at + 8, "rollback", target_generation_id=1,
                               reason="stress rollback to initial snapshot"))

        if index > 0 and index % 31 == 0:
            base = identities[index % len(identities)]
            reused = ProcessIdentity(
                pid=base.pid,
                incarnation=base.incarnation + (index // 31),
                start_time_ms=begin_at,
                pid_namespace=f"pidns-reuse-{seed}-{index}",
                mount_namespace=f"mnt-reuse-{seed}-{index}",
                container_id=f"container-reuse-{seed}-{index}",
                boot_id=BOOT_ID,
            )
            identities.append(reused)
            steps.append(_step(begin_at, "register_process", process=reused.to_dict()))
            chosen = reused
        elif index % 47 == 0:
            chosen = bypass_identity
            blocked_bypasses += 1
        else:
            chosen = rng.choice(identities)

        is_bypass = chosen.audit_enabled is False
        op_id = f"stress-op-{seed}-{index:04d}"
        target = rng.choice(
            [
                f"/mnt/stress/{seed}/{index}",
                f"/var/lib/docker/overlay2/stress-{index}/merged",
                f"/proc/1/root/stress-{index}",
                f"/data/volume-{index}",
            ]
        )
        operation = _operation(
            op_id,
            chosen,
            begin_at,
            target,
            syscall="mount" if rng.random() < 0.75 else "setuid",
            duration_ms=rng.randint(20, 260),
        )
        steps.append(_step(begin_at, "begin_operation", operation=operation.to_dict()))

        if is_bypass:
            continue

        admitted += 1
        end_at = begin_at + operation.duration_ms
        last_time = max(last_time, end_at)
        event_sequence = event_sequences.get(worker_incarnation, 0) + 1
        event_sequences[worker_incarnation] = event_sequence
        event = _event(
            operation,
            end_at,
            event_seq=event_sequence,
            worker_incarnation=worker_incarnation,
            outcome="success",
        )
        steps.append(_step(end_at, "terminal_event", event=event.to_dict()))

    steps.append(_step(last_time + 500, "drain"))
    return ScenarioScript(
        scenario_id=f"stress-{seed}",
        seed=seed,
        steps=tuple(steps),
        expected_admitted_operations=admitted,
        expected_blocked_bypasses=blocked_bypasses,
        convergence_budget_ms=2_000,
    )


def execute_script(
    script: ScenarioScript,
    coordinator: SafeAuditCoordinator | None = None,
    limits: CoordinatorLimits | None = None,
    journal: Any | None = None,
) -> ScenarioRun:
    coordinator = coordinator or SafeAuditCoordinator(
        seed=script.seed, limits=limits, journal=journal
    )
    blocked: list[dict[str, Any]] = []
    ordered = sorted(script.steps, key=lambda step: step.at_ms)

    for step in ordered:
        payload = step.payload
        if step.type == "install_rules":
            coordinator.install_generation(
                [Rule.from_dict(item) for item in payload["rules"]],
                step.at_ms,
                kind=payload.get("generation_kind", "initial"),
                note=payload.get("note", "scenario rules"),
            )
        elif step.type == "register_process":
            coordinator.register_process(
                ProcessIdentity.from_dict(payload["process"]), step.at_ms
            )
        elif step.type == "begin_operation":
            operation = Operation.from_dict(payload["operation"])
            try:
                coordinator.begin_operation(operation, step.at_ms)
            except AuditBypassError as exc:
                blocked.append(
                    {
                        "at_ms": step.at_ms,
                        "op_id": operation.op_id,
                        "process_token": operation.process_token,
                        "error": str(exc),
                    }
                )
        elif step.type == "terminal_event":
            event = RawAuditEvent.from_dict(payload["event"])
            coordinator.submit_raw_event(event, now_ms=step.at_ms)
        elif step.type == "reload_rules":
            coordinator.reload_rules(
                [Rule.from_dict(item) for item in payload["rules"]],
                step.at_ms,
                reason=payload.get("reason", "hot-reload"),
                note=payload.get("note", ""),
            )
        elif step.type == "rollback":
            coordinator.rollback_to_generation(
                int(payload["target_generation_id"]),
                step.at_ms,
                reason=payload.get("reason", "rollback"),
            )
        elif step.type == "restart_worker":
            coordinator.restart_worker(
                step.at_ms, reason=payload.get("reason", "worker-restart")
            )
        elif step.type == "drain":
            coordinator.drain(step.at_ms)
        else:
            raise InvalidScenarioError(f"unknown scenario step type: {step.type}")

    return ScenarioRun(
        script=script,
        coordinator=coordinator,
        executed_steps=len(ordered),
        blocked_bypasses=blocked,
        end_ms=max((step.at_ms for step in ordered), default=0),
    )


def run_primary(
    limits: CoordinatorLimits | None = None, journal: Any | None = None
) -> ScenarioRun:
    return execute_script(build_primary_script(), limits=limits, journal=journal)


def run_stress(
    seed: int,
    operation_count: int = 180,
    limits: CoordinatorLimits | None = None,
    journal: Any | None = None,
) -> ScenarioRun:
    script = build_stress_script(seed, operation_count)
    return execute_script(script, limits=limits, journal=journal)
