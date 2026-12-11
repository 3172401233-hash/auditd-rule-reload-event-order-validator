"""Immutable rule-generation registry with a bounded rule table."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from .bounded import BoundedDict, json_size
from .errors import CapacityExceededError
from .models import GenerationKind, Operation, Rule, RuleGeneration


@dataclass(frozen=True)
class RuleTableLimits:
    max_generations: int = 128
    max_rules_per_generation: int = 64
    max_table_bytes: int = 2_000_000


class RuleTable:
    """Monotonic generation store.

    Rollback does not reuse an old generation id or mutate an old snapshot.  It
    installs a new generation containing a copied known-good rule set.
    """

    def __init__(self, limits: RuleTableLimits | None = None) -> None:
        self.limits = limits or RuleTableLimits()
        self.generations = BoundedDict(
            "rule_table",
            max_entries=self.limits.max_generations,
            max_bytes=self.limits.max_table_bytes,
            estimator=lambda _key, generation: json_size(generation.to_dict()),
        )
        self.active_id = 0
        self._next_generation_id = 1

    def install(
        self,
        rules: Iterable[Rule],
        created_at_ms: int,
        kind: GenerationKind | str = GenerationKind.RELOAD,
        parent_id: int | None = None,
        restored_from_id: int | None = None,
        rollback_id: str | None = None,
        note: str = "",
    ) -> RuleGeneration:
        rule_tuple = tuple(rules)
        if len(rule_tuple) > self.limits.max_rules_per_generation:
            raise CapacityExceededError(
                f"generation has {len(rule_tuple)} rules, limit is "
                f"{self.limits.max_rules_per_generation}"
            )

        kind_value = kind.value if isinstance(kind, GenerationKind) else str(kind)
        generation = RuleGeneration(
            generation_id=self._next_generation_id,
            kind=kind_value,
            rules=rule_tuple,
            created_at_ms=int(created_at_ms),
            parent_id=parent_id,
            restored_from_id=restored_from_id,
            rollback_id=rollback_id,
            note=note,
        )
        self.generations.put(generation.generation_id, generation)
        self._next_generation_id = max(
            self._next_generation_id, generation.generation_id + 1
        )
        self.active_id = generation.generation_id
        return generation

    def restore_generation(self, generation: RuleGeneration) -> RuleGeneration:
        self.generations.put(generation.generation_id, generation)
        self._next_generation_id = max(
            self._next_generation_id, generation.generation_id + 1
        )
        return generation

    def get(self, generation_id: int) -> RuleGeneration:
        return self.generations[int(generation_id)]

    def active(self) -> RuleGeneration:
        if self.active_id == 0:
            raise KeyError("rule table has no active generation")
        return self.get(self.active_id)

    def match_operation(
        self, operation: Operation, generation_id: int | None = None
    ) -> list[Rule]:
        generation = self.get(generation_id if generation_id is not None else self.active_id)
        return [rule for rule in generation.rules if rule.matches(operation)]

    def metrics(self) -> dict[str, object]:
        metrics = self.generations.metrics()
        metrics["active_generation_id"] = self.active_id
        metrics["rule_count"] = sum(len(generation.rules) for generation in self.generations.values())
        metrics["max_rules_per_generation"] = self.limits.max_rules_per_generation
        return metrics
