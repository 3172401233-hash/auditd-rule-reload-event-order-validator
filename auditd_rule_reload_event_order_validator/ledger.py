"""Append-only, idempotent audit record ledger."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from typing import Any

from .bounded import json_size
from .errors import CapacityExceededError, ConflictError
from .models import AuditRecord


class AuditLedger:
    def __init__(self, max_records: int = 100_000, max_bytes: int = 64_000_000) -> None:
        self.max_records = int(max_records)
        self.max_bytes = int(max_bytes)
        self._records_by_op: dict[str, AuditRecord] = {}
        self._event_index: dict[str, str] = {}
        self._order: list[str] = []
        self._bytes = 0
        self.peak_records = 0
        self.peak_bytes = 0
        self.duplicate_appends = 0
        self.conflicts = 0

    def append(self, record: AuditRecord) -> tuple[AuditRecord, bool]:
        existing = self._records_by_op.get(record.op_id)
        if existing is not None:
            if existing != record:
                self.conflicts += 1
                raise ConflictError(
                    f"operation {record.op_id} already has a different record: "
                    f"{existing.record_id} != {record.record_id}"
                )
            self.duplicate_appends += 1
            return existing, False

        other_op = self._event_index.get(record.event_uid)
        if other_op is not None and other_op != record.op_id:
            self.conflicts += 1
            raise ConflictError(
                f"event UID {record.event_uid} is already bound to operation {other_op}"
            )

        stored = replace(record, ledger_offset=len(self._order))
        size = json_size(stored.to_dict())
        if len(self._order) >= self.max_records or self._bytes + size > self.max_bytes:
            raise CapacityExceededError(
                "audit ledger limit exceeded: "
                f"records={len(self._order) + 1}/{self.max_records}, "
                f"bytes={self._bytes + size}/{self.max_bytes}"
            )

        self._records_by_op[stored.op_id] = stored
        self._event_index[stored.event_uid] = stored.op_id
        self._order.append(stored.op_id)
        self._bytes += size
        self.peak_records = max(self.peak_records, len(self._order))
        self.peak_bytes = max(self.peak_bytes, self._bytes)
        return stored, True

    def restore(self, record: AuditRecord) -> AuditRecord:
        existing = self._records_by_op.get(record.op_id)
        if existing is not None:
            return existing
        stored = replace(
            record,
            ledger_offset=record.ledger_offset if record.ledger_offset else len(self._order),
        )
        self._records_by_op[stored.op_id] = stored
        self._event_index[stored.event_uid] = stored.op_id
        if stored.op_id not in self._order:
            self._order.append(stored.op_id)
        self._bytes += json_size(stored.to_dict())
        self.peak_records = max(self.peak_records, len(self._order))
        self.peak_bytes = max(self.peak_bytes, self._bytes)
        return stored

    def get_by_op(self, op_id: str) -> AuditRecord | None:
        return self._records_by_op.get(op_id)

    def get_op_for_event(self, event_uid: str) -> str | None:
        return self._event_index.get(event_uid)

    @property
    def records(self) -> list[AuditRecord]:
        return [self._records_by_op[op_id] for op_id in self._order]

    def __len__(self) -> int:
        return len(self._order)

    def fingerprint(self) -> str:
        canonical = json.dumps(
            [record.to_dict() for record in self.records],
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def metrics(self) -> dict[str, Any]:
        return {
            "name": "audit_ledger",
            "records": len(self._order),
            "estimated_bytes": self._bytes,
            "max_records": self.max_records,
            "max_bytes": self.max_bytes,
            "peak_records": self.peak_records,
            "peak_bytes": self.peak_bytes,
            "duplicate_appends": self.duplicate_appends,
            "conflicts": self.conflicts,
            "fingerprint": self.fingerprint(),
        }
