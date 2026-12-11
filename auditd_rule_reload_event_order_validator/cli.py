"""Command-line interface for deterministic acceptance and demo runs."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .validator import run_acceptance, write_demo_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="auditd-rule-reload-event-order-validator",
        description="Deterministic auditd rule reload event-order validator",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    acceptance = subparsers.add_parser("acceptance", help="run primary and stress acceptance")
    acceptance.add_argument(
        "--seeds",
        default="7,42,101,20261212",
        help="comma-separated deterministic stress seeds",
    )
    acceptance.add_argument("--stress-ops", type=int, default=180, help="operations per stress seed")
    acceptance.add_argument(
        "--output",
        default="artifacts/audit-acceptance.json",
        help="JSON report output path",
    )
    acceptance.add_argument("--strict", action="store_true", help="exit nonzero on any failed gate")

    demo = subparsers.add_parser("demo", help="run the primary interleaving scenario")
    demo.add_argument(
        "--output",
        default="artifacts/audit-demo-report.json",
        help="JSON report output path",
    )
    return parser


def _parse_seeds(value: str) -> list[int]:
    return [int(item.strip()) for item in value.split(",") if item.strip()]


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "acceptance":
        seeds = _parse_seeds(args.seeds)
        report = run_acceptance(
            seeds=seeds,
            stress_ops=args.stress_ops,
            output_path=args.output,
        )
        summary = report["primary"]["summary"]
        print(
            "acceptance "
            f"gates {report['gate_summary']['passed']}/{report['gate_summary']['total']} passed "
            f"max_convergence={report['measured']['max_convergence_ms']}ms "
            f"records={summary['final_records']} "
            f"fingerprint={summary['ledger_fingerprint']}"
        )
        print(f"report: {Path(args.output).resolve()}")
        if not report["overall_passed"] or (args.strict and report["gate_summary"]["failed"]):
            print(json.dumps(report["gate_summary"], ensure_ascii=False), file=sys.stderr)
            for stress in report["stress"]:
                if not stress["passed"]:
                    print(
                        f"seed {stress['seed']} failed: "
                        f"{len(stress['violations'])} violations",
                        file=sys.stderr,
                    )
            if not report["primary"]["passed"]:
                for violation in report["primary"]["violations"]:
                    print(f"primary violation: {violation['code']}: {violation['message']}", file=sys.stderr)
            return 1
        return 0

    if args.command == "demo":
        report = write_demo_report(args.output)
        summary = report["summary"]
        print(
            f"primary scenario passed={report['passed']} "
            f"records={summary['final_records']} "
            f"blocked_bypasses={summary['blocked_bypasses']} "
            f"max_convergence={summary['max_convergence_ms']}ms "
            f"fingerprint={summary['ledger_fingerprint']}"
        )
        print(f"report: {Path(args.output).resolve()}")
        return 0 if report["passed"] else 1

    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
