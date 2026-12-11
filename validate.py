#!/usr/bin/env python3
"""Root entry point for ``python3 validate.py ...``."""

from auditd_rule_reload_event_order_validator.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
