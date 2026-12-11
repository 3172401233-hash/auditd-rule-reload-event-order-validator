"""Typed failures for the audit ordering reference model."""

from __future__ import annotations


class AuditValidatorError(Exception):
    """Base class for all validator failures."""


class CapacityExceededError(AuditValidatorError):
    """A bounded table or queue reached its hard entry or byte limit."""


class MemoryLimitExceeded(CapacityExceededError):
    """Compatibility alias for the memory-limit failure."""


class IdentityFenceError(AuditValidatorError):
    """An event tried to cross a process, incarnation, or namespace fence."""


class AuditBypassError(AuditValidatorError):
    """A privileged operation reached the audit gate without audit context."""


class ConflictError(AuditValidatorError):
    """Two incompatible final records claim the same operation or event."""


class InvalidScenarioError(AuditValidatorError):
    """A deterministic scenario script is malformed or impossible."""
