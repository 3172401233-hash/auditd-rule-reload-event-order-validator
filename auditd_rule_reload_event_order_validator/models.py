"""Immutable domain records for generations, identities, operations and events."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class StrEnum(str, Enum):
    def __str__(self) -> str:
        return str(self.value)


class GenerationKind(StrEnum):
    INITIAL = "initial"
    RELOAD = "reload"
    ROLLBACK = "rollback"


class RecordVerdict(StrEnum):
    RECORDED = "recorded"
    DENIED = "denied"
    BYPASS_BLOCKED = "bypass-blocked"


@dataclass(frozen=True)
class Rule:
    rule_id: str
    syscall: str = "*"
    action: str = "audit"
    path_prefix: str | None = None
    capability: str | None = None
    namespace_kind: str | None = None
    priority: int = 100
    severity: str = "medium"
    description: str = ""

    def matches(self, operation: "Operation") -> bool:
        if self.syscall != "*" and self.syscall != operation.syscall:
            return False
        if self.path_prefix is not None and not operation.target.startswith(self.path_prefix):
            return False
        if self.capability is not None and self.capability not in operation.capabilities:
            return False
        if self.namespace_kind is not None and self.namespace_kind != operation.namespace_kind:
            return False
        return True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Rule":
        return cls(**data)


@dataclass(frozen=True)
class RuleGeneration:
    generation_id: int
    kind: str
    rules: tuple[Rule, ...]
    created_at_ms: int
    parent_id: int | None = None
    restored_from_id: int | None = None
    rollback_id: str | None = None
    note: str = ""
    content_hash: str = ""

    def __post_init__(self) -> None:
        if not self.content_hash:
            canonical = json.dumps(
                [rule.to_dict() for rule in self.rules],
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            object.__setattr__(self, "content_hash", hashlib.sha256(canonical).hexdigest())

    @property
    def rule_ids(self) -> tuple[str, ...]:
        return tuple(rule.rule_id for rule in self.rules)

    def to_dict(self) -> dict[str, Any]:
        return {
            "generation_id": self.generation_id,
            "kind": self.kind,
            "rules": [rule.to_dict() for rule in self.rules],
            "created_at_ms": self.created_at_ms,
            "parent_id": self.parent_id,
            "restored_from_id": self.restored_from_id,
            "rollback_id": self.rollback_id,
            "note": self.note,
            "content_hash": self.content_hash,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RuleGeneration":
        return cls(
            generation_id=int(data["generation_id"]),
            kind=str(data["kind"]),
            rules=tuple(Rule.from_dict(item) for item in data.get("rules", [])),
            created_at_ms=int(data["created_at_ms"]),
            parent_id=data.get("parent_id"),
            restored_from_id=data.get("restored_from_id"),
            rollback_id=data.get("rollback_id"),
            note=str(data.get("note", "")),
            content_hash=str(data.get("content_hash", "")),
        )


@dataclass(frozen=True)
class ProcessIdentity:
    pid: int
    incarnation: int
    start_time_ms: int
    pid_namespace: str
    mount_namespace: str
    container_id: str | None = None
    audit_enabled: bool = True
    boot_id: str = "boot-82592"

    @property
    def process_key(self) -> tuple[Any, ...]:
        return (
            self.boot_id,
            self.pid,
            self.incarnation,
            self.pid_namespace,
            self.mount_namespace,
        )

    @property
    def process_token(self) -> str:
        return (
            f"proc/{self.boot_id}/{self.pid}/inc{self.incarnation}/"
            f"{self.pid_namespace}/{self.mount_namespace}"
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ProcessIdentity":
        return cls(**data)


@dataclass
class Operation:
    op_id: str
    pid: int
    incarnation: int
    pid_namespace: str
    mount_namespace: str
    syscall: str
    target: str
    started_at_ms: int
    capabilities: tuple[str, ...] = ()
    container_id: str | None = None
    namespace_kind: str = "mnt"
    outcome: str = "success"
    duration_ms: int = 0
    process_token: str | None = None
    pinned_generation_id: int | None = None

    def identity_fields(self) -> dict[str, Any]:
        return {
            "pid": self.pid,
            "incarnation": self.incarnation,
            "pid_namespace": self.pid_namespace,
            "mount_namespace": self.mount_namespace,
        }

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Operation":
        return cls(**data)


@dataclass(frozen=True)
class RawAuditEvent:
    op_id: str
    event_seq: int
    worker_epoch_id: str
    at_ms: int
    syscall: str
    target: str
    process_token: str
    pid: int
    incarnation: int
    pid_namespace: str
    mount_namespace: str
    outcome: str = "success"
    event_kind: str = "syscall-exit"
    payload: dict[str, Any] = field(default_factory=dict)

    @property
    def event_uid(self) -> str:
        return f"{self.worker_epoch_id}:audit-seq-{self.event_seq}"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RawAuditEvent":
        return cls(**data)


@dataclass(frozen=True)
class AuditRecord:
    record_id: str
    op_id: str
    event_uid: str
    generation_id: int
    generation_hash: str
    worker_epoch_id: str
    process_token: str
    pid: int
    incarnation: int
    pid_namespace: str
    mount_namespace: str
    syscall: str
    target: str
    matched_rule_ids: tuple[str, ...]
    matched_rule_id: str
    verdict: str
    outcome: str
    operation_started_at_ms: int
    recorded_at_ms: int
    ledger_offset: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AuditRecord":
        return cls(**data)


@dataclass(frozen=True)
class RollbackRecord:
    rollback_id: str
    requested_at_ms: int
    source_generation_id: int
    target_snapshot_generation_id: int
    restored_generation_id: int
    reason: str
    restored_rule_hash: str
    revoked_rule_ids: tuple[str, ...]
    status: str = "committed"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RollbackRecord":
        return cls(**data)


@dataclass
class SwitchBarrier:
    barrier_id: str
    kind: str
    requested_at_ms: int
    installed_at_ms: int
    previous_generation_id: int
    new_generation_id: int
    boundary_op_ids: tuple[str, ...]
    status: str = "open"
    converged_at_ms: int | None = None
    latency_ms: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SwitchBarrier":
        return cls(**data)


@dataclass(frozen=True)
class Violation:
    code: str
    message: str
    severity: str = "error"
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
