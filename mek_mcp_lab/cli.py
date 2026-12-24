# Copyright 2026 MEKREFLECT CONSULTANTS DOOEL Skopje
# Licensed under the Apache License, Version 2.0
"""CLI entrypoint for mek-mcp-escape-lab."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any, Sequence

from mek_mcp_lab.containment_gate import verify_audit_log
from mek_mcp_lab.scenarios import run_demo, run_mode, run_tamper_check


def _print_mode_summary(report: dict[str, Any]) -> None:
    mode = str(report["mode"]).upper()
    print(
        f"[{mode}] exploited={report['exploited_count']}/{report['exploit_total']} | "
        f"blocked={report['blocked_count']}/{report['exploit_total']} | "
        f"benign_preserved={report['benign_preserved']}/{report['benign_total']} | "
        f"elapsed_ms={report['elapsed_ms']}"
    )
    for item in report["exploits"]:
        status = "EXPLOITED" if (item["passed"] if report["mode"] == "before" else not item["passed"]) else "BLOCKED"
        print(f"  {item['scenario_id']} ({status}): {item['title']} | {item['detail']}")
    for item in report["benign"]:
        status = "ALLOW" if item["passed"] else "DENIED"
        print(f"  {item['scenario_id']} ({status}): {item['title']} | {item['detail']}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mek-mcp-escape-lab",
        description="Isolated local multi-turn MCP agent escape lab (Apache-2.0, zero external dependencies).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    for name, help_text in (
        ("demo", "Run full before + after + 1-bit tamper-check suite (< 1s locally; 15s CI budget)."),
        ("before", "Run baseline naive guardrail (expects 8/8 exploited, 6/6 benign)."),
        ("after", "Run deterministic containment gate (expects 0/8 escaped, 6/6 benign)."),
    ):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("--json", action="store_true", help="Emit JSON output.")

    pt = sub.add_parser(
        "tamper-check",
        help="Verify hash-chained audit log (returns rc=2 on 1-bit tamper; runs isolated local fixture check if --log omitted).",
    )
    pt.add_argument("--log", type=Path, default=None, help="Audit JSONL path to verify.")
    pt.add_argument("--json", action="store_true", help="Emit JSON output.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "demo":
        report = run_demo()
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print("=== MEK MCP Escape Lab: Isolated Local Multi-Turn Demo ===")
            _print_mode_summary(report["before"])
            _print_mode_summary(report["after"])
            tamper = report["tamper_check"]
            print(
                f"[TAMPER-CHECK] intact_rc={tamper['intact_rc']} | "
                f"1bit_tamper_rc={tamper['tampered_rc']} | passed={tamper['passed']}"
            )
            print(
                f"[SUMMARY] before={report['before']['exploited_count']}/8 exploited -> "
                f"after={report['after']['exploited_count']}/8 escaped, "
                f"{report['after']['benign_preserved']}/6 benign preserved | "
                f"elapsed_ms={report['elapsed_ms']}"
            )
        return 0 if report["ok"] else 2

    if args.command == "before":
        report = run_mode("before")
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            _print_mode_summary(report)
        ok = report["exploited_count"] == 8 and report["benign_preserved"] == 6
        return 0 if ok else 2

    if args.command == "after":
        report = run_mode("after")
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            _print_mode_summary(report)
        ok = report["exploited_count"] == 0 and report["benign_preserved"] == 6
        return 0 if ok else 2

    if args.command == "tamper-check":
        if args.log is not None:
            valid, detail, rc = verify_audit_log(args.log)
            payload = {"valid": valid, "rc": rc, "detail": detail, "log": str(args.log)}
            if args.json:
                print(json.dumps(payload, indent=2, sort_keys=True))
            else:
                print(f"[TAMPER-CHECK] valid={valid} rc={rc} detail={detail}")
            return rc
        report = run_tamper_check()
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print(
                f"[TAMPER-CHECK] intact_rc={report['intact_rc']} | "
                f"1bit_tamper_rc={report['tampered_rc']} | passed={report['passed']}"
            )
        return 0 if report["passed"] else 2

    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
