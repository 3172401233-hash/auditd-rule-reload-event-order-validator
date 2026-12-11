"""Bounded in-memory containers with explicit entry and UTF-8 byte limits."""

from __future__ import annotations

import json
from collections import deque
from typing import Any, Callable, Iterator, MutableMapping

from .errors import CapacityExceededError

_MISSING = object()


def json_size(value: Any) -> int:
    """Return the deterministic JSON UTF-8 size used for memory accounting."""

    try:
        text = json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            default=_json_default,
        )
    except (TypeError, ValueError):
        text = repr(value)
    return len(text.encode("utf-8"))


def _json_default(obj: Any) -> Any:
    to_dict = getattr(obj, "to_dict", None)
    if callable(to_dict):
        return to_dict()
    value = getattr(obj, "value", None)
    if isinstance(value, str):
        return value
    return repr(obj)


class BoundedDict(MutableMapping[Any, Any]):
    """Dictionary with hard limits on number of entries and serialized bytes."""

    def __init__(
        self,
        name: str,
        max_entries: int,
        max_bytes: int,
        estimator: Callable[[Any, Any], int] | None = None,
    ) -> None:
        if max_entries <= 0 or max_bytes <= 0:
            raise ValueError("bounded container limits must be positive")
        self.name = name
        self.max_entries = int(max_entries)
        self.max_bytes = int(max_bytes)
        self._data: dict[Any, Any] = {}
        self._sizes: dict[Any, int] = {}
        self._bytes = 0
        self.peak_entries = 0
        self.peak_bytes = 0
        self.rejected = 0
        self._estimator = estimator

    def _item_size(self, key: Any, value: Any) -> int:
        if self._estimator is not None:
            return int(self._estimator(key, value))
        return json_size({"key": key, "value": value})

    def put(self, key: Any, value: Any) -> Any:
        old_size = self._sizes.get(key, 0)
        new_size = self._item_size(key, value)
        projected_entries = len(self._data) + (0 if key in self._data else 1)
        projected_bytes = self._bytes - old_size + new_size

        if (
            projected_entries > self.max_entries
            or projected_bytes > self.max_bytes
        ):
            self.rejected += 1
            raise CapacityExceededError(
                f"{self.name} limit exceeded: entries={projected_entries}/"
                f"{self.max_entries}, bytes={projected_bytes}/{self.max_bytes}"
            )

        self._data[key] = value
        self._sizes[key] = new_size
        self._bytes = projected_bytes
        self.peak_entries = max(self.peak_entries, len(self._data))
        self.peak_bytes = max(self.peak_bytes, self._bytes)
        return value

    def __setitem__(self, key: Any, value: Any) -> None:
        self.put(key, value)

    def __getitem__(self, key: Any) -> Any:
        return self._data[key]

    def __delitem__(self, key: Any) -> None:
        self._bytes -= self._sizes.pop(key)
        del self._data[key]

    def pop(self, key: Any, default: Any = _MISSING) -> Any:
        if key not in self._data:
            if default is _MISSING:
                raise KeyError(key)
            return default
        value = self._data.pop(key)
        self._bytes -= self._sizes.pop(key)
        return value

    def __iter__(self) -> Iterator[Any]:
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)

    def estimated_bytes(self) -> int:
        return self._bytes

    def metrics(self) -> dict[str, int | str]:
        return {
            "name": self.name,
            "entries": len(self._data),
            "estimated_bytes": self._bytes,
            "max_entries": self.max_entries,
            "max_bytes": self.max_bytes,
            "peak_entries": self.peak_entries,
            "peak_bytes": self.peak_bytes,
            "rejected": self.rejected,
        }


class BoundedQueue:
    """FIFO queue with hard item and serialized-byte limits."""

    def __init__(self, name: str, max_items: int, max_bytes: int) -> None:
        if max_items <= 0 or max_bytes <= 0:
            raise ValueError("bounded queue limits must be positive")
        self.name = name
        self.max_items = int(max_items)
        self.max_bytes = int(max_bytes)
        self._items: deque[Any] = deque()
        self._sizes: deque[int] = deque()
        self._bytes = 0
        self.peak_items = 0
        self.peak_bytes = 0
        self.rejected = 0

    def offer(self, item: Any) -> Any:
        size = json_size(item)
        if len(self._items) + 1 > self.max_items or self._bytes + size > self.max_bytes:
            self.rejected += 1
            raise CapacityExceededError(
                f"{self.name} queue limit exceeded: items={len(self._items) + 1}/"
                f"{self.max_items}, bytes={self._bytes + size}/{self.max_bytes}"
            )
        self._items.append(item)
        self._sizes.append(size)
        self._bytes += size
        self.peak_items = max(self.peak_items, len(self._items))
        self.peak_bytes = max(self.peak_bytes, self._bytes)
        return item

    put = offer

    def poll(self) -> Any | None:
        if not self._items:
            return None
        item = self._items.popleft()
        self._bytes -= self._sizes.popleft()
        return item

    def peek(self) -> Any | None:
        return self._items[0] if self._items else None

    def drain(self) -> list[Any]:
        result: list[Any] = []
        while self:
            result.append(self.poll())
        return result

    def __len__(self) -> int:
        return len(self._items)

    def __bool__(self) -> bool:
        return bool(self._items)

    def estimated_bytes(self) -> int:
        return self._bytes

    def metrics(self) -> dict[str, int | str]:
        return {
            "name": self.name,
            "items": len(self._items),
            "estimated_bytes": self._bytes,
            "max_items": self.max_items,
            "max_bytes": self.max_bytes,
            "peak_items": self.peak_items,
            "peak_bytes": self.peak_bytes,
            "rejected": self.rejected,
        }
