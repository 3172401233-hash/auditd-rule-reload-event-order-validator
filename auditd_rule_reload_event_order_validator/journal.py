"""Append-only deterministic journal used for worker restart recovery."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


class Journal:
    """In-memory WAL with an optional JSON Lines durability path."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path is not None else None
        self.entries: list[dict[str, Any]] = []
        if self.path is not None and self.path.exists():
            self._load_existing()

    def append(self, kind: str, **payload: Any) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "offset": len(self.entries),
            "kind": kind,
            **payload,
        }
        self.entries.append(entry)
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(
                    json.dumps(entry, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                )
                handle.write("\n")
        return entry

    def _load_existing(self) -> None:
        assert self.path is not None
        with self.path.open("r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if line:
                    self.entries.append(json.loads(line))

    def replay(self) -> list[dict[str, Any]]:
        return list(self.entries)

    def kinds(self) -> list[str]:
        return [str(entry.get("kind")) for entry in self.entries]
