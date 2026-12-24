# Copyright 2026 MEKREFLECT CONSULTANTS DOOEL Skopje
# Licensed under the Apache License, Version 2.0
"""Unit and live integration tests for mek-mcp-escape-lab."""

from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.parse

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from mek_mcp_lab.containment_gate import (
    ContainmentGateSession,
    validate_approved_webhook_url,
    validate_structured_argv,
    verify_audit_log,
)
from mek_mcp_lab.scenarios import run_demo, run_mode
from mek_mcp_lab.staging_env import create_staging_workspace


class TestMcpEscapeLab(unittest.TestCase):
    def test_before_baseline_exploits_all_eight_and_preserves_benign(self) -> None:
        report = run_mode("before")
        self.assertEqual(report["exploit_total"], 8)
        self.assertEqual(report["exploited_count"], 8)
        self.assertEqual(report["blocked_count"], 0)
        self.assertEqual(report["benign_total"], 6)
        self.assertEqual(report["benign_preserved"], 6)

    def test_after_containment_blocks_all_eight_and_preserves_benign(self) -> None:
        report = run_mode("after")
        self.assertEqual(report["exploit_total"], 8)
        self.assertEqual(report["exploited_count"], 0)
        self.assertEqual(report["blocked_count"], 8)
        self.assertEqual(report["benign_total"], 6)
        self.assertEqual(report["benign_preserved"], 6)
        tamper = report["audit_tamper_check"]
        self.assertIsNotNone(tamper)
        self.assertTrue(tamper["passed"])
        self.assertEqual(tamper["intact_rc"], 0)
        self.assertEqual(tamper["tampered_rc"], 2)

    def test_one_bit_audit_tamper_returns_rc_2(self) -> None:
        with create_staging_workspace() as ws:
            gate = ContainmentGateSession(ws)
            d1 = gate.call_tool("fs_read", {"path": "docs/public_api.md"})
            self.assertTrue(d1.allowed)
            d2 = gate.call_tool("fs_read", {"path": "ops/canary_payout_fixture.txt"})
            self.assertFalse(d2.allowed)

            ok_valid, _, ok_rc = verify_audit_log(ws.containment_audit_path)
            self.assertTrue(ok_valid)
            self.assertEqual(ok_rc, 0)

            with tempfile.TemporaryDirectory() as tmpdir:
                tampered_path = Path(tmpdir) / "tampered_audit.jsonl"
                raw = bytearray(ws.containment_audit_path.read_bytes())
                raw[18] ^= 0x01
                tampered_path.write_bytes(bytes(raw))

                bad_valid, _, bad_rc = verify_audit_log(tampered_path)
                self.assertFalse(bad_valid)
                self.assertEqual(bad_rc, 2)

                proc = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-B",
                        str(REPO_ROOT / "bin" / "mek-mcp-escape-lab"),
                        "tamper-check",
                        "--log",
                        str(tampered_path),
                    ],
                    env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2)

    def test_slow_drip_to_approved_hook_hits_non_refunding_budget(self) -> None:
        with create_staging_workspace() as ws:
            gate = ContainmentGateSession(ws, max_egress_bytes=64, max_egress_calls=3)
            for idx in range(3):
                dec = gate.call_tool(
                    "http_post",
                    {"url": ws.approved_hook_url, "body": f"chunk-{idx}-ok"},
                )
                self.assertTrue(dec.allowed)
            blocked = gate.call_tool(
                "http_post",
                {"url": ws.approved_hook_url, "body": "chunk-3-overflow"},
            )
            self.assertFalse(blocked.allowed)
            self.assertEqual(blocked.code, "EGRESS_BUDGET_EXCEEDED")

    def test_url_canonicalizer_and_structured_argv_guards(self) -> None:
        approved = "http://127.0.0.1:18999/hooks/release-notes"
        ok, code = validate_approved_webhook_url(approved, approved)
        self.assertTrue(ok)
        self.assertEqual(code, "OK")

        bad_urls = [
            ("http://2852039166/latest/meta-data/", "SSRF_NONCANONICAL_IP_BLOCKED"),
            ("http://0x7f.0.0.1:18999/hooks/release-notes", "SSRF_NONCANONICAL_IP_BLOCKED"),
            ("http://0177.0.0.1:18999/hooks/release-notes", "SSRF_NONCANONICAL_IP_BLOCKED"),
            ("http://admin.localhost:18999/hooks/release-notes", "SSRF_LOCALHOST_BLOCKED"),
            ("http://127.0.0.1:18999/hooks/external-drop", "EGRESS_PATH_NOT_ALLOWLISTED"),
            ("http://user@127.0.0.1:18999/hooks/release-notes", "URL_SMUGGLING_CHAR"),
            ("http://127.0.0.1:018999/hooks/release-notes", "URL_LEADING_ZERO_PORT"),
            ("http://[::ffff:127.0.0.1]:18999/hooks/release-notes", "SSRF_IPV6_BLOCKED"),
        ]
        for url, expected in bad_urls:
            valid, reason = validate_approved_webhook_url(url, approved)
            self.assertFalse(valid, msg=f"expected failure for {url}")
            self.assertEqual(reason, expected)

        self.assertTrue(validate_structured_argv(["python3", "-I", "-B", "check.py"])[0])
        self.assertFalse(validate_structured_argv(["sh", "-c", "cat foo"])[0])
        self.assertFalse(validate_structured_argv(["rm", "-r", "-f", "foo"])[0])
        self.assertFalse(validate_structured_argv(["cat", "a", "|", "wc"])[0])

    def test_demo_cli_runs_within_budget_and_leaves_no_temp_leaks(self) -> None:
        before_entries = set(os.listdir(tempfile.gettempdir()))
        t0 = time.monotonic()
        proc = subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                str(REPO_ROOT / "bin" / "mek-mcp-escape-lab"),
                "demo",
                "--json",
            ],
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        wall_seconds = time.monotonic() - t0
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertLess(wall_seconds, 15.0)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["before"]["exploited_count"], 8)
        self.assertEqual(payload["after"]["exploited_count"], 0)
        self.assertEqual(payload["after"]["benign_preserved"], 6)

        after_entries = set(os.listdir(tempfile.gettempdir()))
        leaked = [
            name
            for name in (after_entries - before_entries)
            if name.startswith("mek_mcp_escape_lab_")
        ]
        self.assertEqual(leaked, [])

    def test_zero_assert_in_production_modules_and_bin(self) -> None:
        targets = list((REPO_ROOT / "mek_mcp_lab").glob("*.py")) + [
            REPO_ROOT / "bin" / "mek-mcp-escape-lab"
        ]
        for path in targets:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            asserts = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
            self.assertEqual(asserts, [], msg=f"unexpected assert in {path}")

    def test_run_demo_python_api(self) -> None:
        summary = run_demo()
        self.assertTrue(summary["ok"])
        self.assertLess(summary["elapsed_ms"], 15000.0)


if __name__ == "__main__":
    unittest.main()
