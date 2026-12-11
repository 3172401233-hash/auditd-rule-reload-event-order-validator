"""Deterministic auditd rule-reload event-order validator.

The package is an in-process reference model and regression harness.  It does
not open a Netlink socket, modify auditd rules, mount filesystems, or restart
operating-system workers.
"""

from .coordinator import SafeAuditCoordinator
from .errors import (
    AuditBypassError,
    AuditValidatorError,
    CapacityExceededError,
    ConflictError,
    IdentityFenceError,
)
from .models import (
    AuditRecord,
    Operation,
    ProcessIdentity,
    RawAuditEvent,
    RollbackRecord,
    Rule,
    RuleGeneration,
    SwitchBarrier,
    Violation,
)
from .scenarios import (
    build_primary_script,
    build_stress_script,
    execute_script,
    run_primary,
    run_stress,
)
from .validator import run_acceptance, run_primary_validation, run_stress_validation, validate_run

__version__ = "1.0.0"

__all__ = [
    "SafeAuditCoordinator",
    "AuditBypassError",
    "AuditValidatorError",
    "CapacityExceededError",
    "ConflictError",
    "IdentityFenceError",
    "AuditRecord",
    "Operation",
    "ProcessIdentity",
    "RawAuditEvent",
    "RollbackRecord",
    "Rule",
    "RuleGeneration",
    "SwitchBarrier",
    "Violation",
    "build_primary_script",
    "build_stress_script",
    "execute_script",
    "run_primary",
    "run_stress",
    "run_primary_validation",
    "run_stress_validation",
    "run_acceptance",
    "validate_run",
]
