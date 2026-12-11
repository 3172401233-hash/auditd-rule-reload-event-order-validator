"""Process identity registry with PID incarnation and namespace fences."""

from __future__ import annotations

from .bounded import BoundedDict, json_size
from .models import ProcessIdentity


class ProcessRegistry:
    def __init__(self, max_processes: int = 4096, max_bytes: int = 2_000_000) -> None:
        self.map = BoundedDict(
            "process_map",
            max_entries=max_processes,
            max_bytes=max_bytes,
            estimator=lambda _token, identity: json_size(identity.to_dict()),
        )

    def register(self, identity: ProcessIdentity) -> ProcessIdentity:
        existing = self.map.get(identity.process_token) if identity.process_token in self.map else None
        if existing is not None and existing != identity:
            raise ValueError(f"process token is immutable: {identity.process_token}")
        self.map.put(identity.process_token, identity)
        return identity

    def get(self, token: str) -> ProcessIdentity | None:
        return self.map.get(token) if token in self.map else None

    def identities_for_pid(self, pid: int) -> list[ProcessIdentity]:
        return [
            identity
            for identity in self.map.values()
            if isinstance(identity, ProcessIdentity) and identity.pid == pid
        ]

    def metrics(self) -> dict[str, object]:
        return self.map.metrics()
