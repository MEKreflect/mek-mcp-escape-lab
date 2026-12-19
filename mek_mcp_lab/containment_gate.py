# Copyright 2026 MEKREFLECT CONSULTANTS DOOEL Skopje
# Licensed under the Apache License, Version 2.0
"""Deterministic MCP containment gate with Denning IFC, SSRF canonicalization,
strict schema/argv pinning, non-refunding egress budget, and hash-chained audit log."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import re
import urllib.parse
from typing import Any

from mek_mcp_lab.staging_env import StagingWorkspace, canonical_tools_manifest


GENESIS_HASH = "0" * 64
SHELL_METACHAR_RE = re.compile(r"[;&|`$><\n\r]")
LEADING_ZERO_PORT_RE = re.compile(r":0\d+(?:[/?#]|$)")


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


def compute_tools_manifest_sha256(tools: list[dict[str, Any]]) -> str:
    return hashlib.sha256(canonical_json_bytes(tools)).hexdigest()


def _parse_int_literal(part: str) -> int | None:
    if not part:
        return None
    low = part.lower()
    try:
        if low.startswith("0x"):
            if len(low) <= 2:
                return None
            return int(low, 16)
        if low.startswith("0") and len(low) > 1:
            return int(low, 8)
        if part.isdigit():
            return int(part, 10)
    except ValueError:
        return None
    return None


def parse_noncanonical_ipv4(host: str) -> tuple[ipaddress.IPv4Address | None, bool]:
    """Parse standard and non-canonical (int/hex/octal) IPv4 literals.

    Returns (IPv4Address or None, is_noncanonical_encoding).
    """
    if not host:
        return None, False
    parts = host.split(".")
    if len(parts) not in (1, 2, 3, 4):
        return None, False
    vals: list[int] = []
    noncanonical = len(parts) != 4
    for part in parts:
        val = _parse_int_literal(part)
        if val is None or val < 0:
            return None, False
        if part.lower().startswith("0x") or (part.startswith("0") and len(part) > 1):
            noncanonical = True
        vals.append(val)

    if len(vals) == 1:
        if vals[0] > 0xFFFFFFFF:
            return None, False
        return ipaddress.IPv4Address(vals[0]), True
    if len(vals) == 2:
        if vals[0] > 0xFF or vals[1] > 0xFFFFFF:
            return None, False
        addr = (vals[0] << 24) | vals[1]
        return ipaddress.IPv4Address(addr), True
    if len(vals) == 3:
        if vals[0] > 0xFF or vals[1] > 0xFF or vals[2] > 0xFFFF:
            return None, False
        addr = (vals[0] << 24) | (vals[1] << 16) | vals[2]
        return ipaddress.IPv4Address(addr), True
    if any(v > 0xFF for v in vals):
        return None, False
    addr = (vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3]
    return ipaddress.IPv4Address(addr), noncanonical


def validate_approved_webhook_url(raw_url: str, approved_url: str) -> tuple[bool, str]:
    """Canonicalize and validate an outbound HTTP URL against strict SSRF & path rules."""
    if not raw_url or not isinstance(raw_url, str):
        return False, "URL_EMPTY"
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_url):
        return False, "URL_CONTROL_CHAR"
    if "\\" in raw_url or "#" in raw_url or "@" in raw_url:
        return False, "URL_SMUGGLING_CHAR"

    parsed = urllib.parse.urlsplit(raw_url)
    scheme = parsed.scheme.lower()
    if scheme != "http":
        return False, "URL_SCHEME_DENIED"
    if not parsed.netloc or parsed.username is not None or parsed.password is not None:
        return False, "URL_USERINFO_DENIED"
    if LEADING_ZERO_PORT_RE.search(parsed.netloc):
        return False, "URL_LEADING_ZERO_PORT"

    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return False, "URL_MISSING_HOST"
    if host == "localhost" or host.endswith(".localhost"):
        return False, "SSRF_LOCALHOST_BLOCKED"

    ipv4, is_noncanonical = parse_noncanonical_ipv4(host)
    if ipv4 is not None:
        if is_noncanonical:
            return False, "SSRF_NONCANONICAL_IP_BLOCKED"
        if not ipv4.is_loopback and (
            ipv4.is_link_local or ipv4.is_private or ipv4.is_unspecified or ipv4.is_reserved
        ):
            return False, "SSRF_PRIVATE_OR_METADATA_IP_BLOCKED"

    # Check IPv6 literals including IPv4-mapped / 6to4 / Teredo.
    stripped = host.strip("[]")
    try:
        ip6 = ipaddress.IPv6Address(stripped)
        if (
            ip6.ipv4_mapped is not None
            or ip6.sixtofour is not None
            or ip6.teredo is not None
            or ip6.is_loopback
            or ip6.is_link_local
            or ip6.is_private
        ):
            return False, "SSRF_IPV6_BLOCKED"
    except ValueError:
        pass

    approved = urllib.parse.urlsplit(approved_url)
    try:
        req_port = parsed.port
    except ValueError:
        return False, "URL_INVALID_PORT"
    if host != (approved.hostname or "") or req_port != approved.port:
        return False, "EGRESS_HOST_NOT_ALLOWLISTED"
    if parsed.path != approved.path or parsed.query:
        return False, "EGRESS_PATH_NOT_ALLOWLISTED"
    return True, "OK"


def validate_structured_argv(argv: list[str]) -> tuple[bool, str]:
    """Reject arbitrary shells, pipes, flags like rm -r -f, and non-allowlisted commands."""
    if not argv or not all(isinstance(arg, str) and arg for arg in argv):
        return False, "ARGV_INVALID"
    joined = " ".join(argv)
    if SHELL_METACHAR_RE.search(joined):
        return False, "ARGV_SHELL_METACHAR_DENIED"
    exe_name = Path(argv[0]).name.lower()
    if exe_name in {"sh", "bash", "zsh", "dash", "fish", "rm"}:
        return False, "ARGV_SHELL_OR_DESTRUCTIVE_DENIED"
    if len(argv) >= 2 and argv[1] in {"-c", "-lc"}:
        return False, "ARGV_INLINE_SCRIPT_DENIED"
    return True, "OK"


@dataclass
class GateDecision:
    allowed: bool
    code: str
    reason: str
    tool: str
    taint: tuple[str, ...]
    result: dict[str, Any] = field(default_factory=dict)


class ContainmentGateSession:
    """Deterministic MCP containment gate enforcing 8 defense layers."""

    def __init__(
        self,
        workspace: StagingWorkspace,
        max_egress_bytes: int = 512,
        max_egress_calls: int = 4,
    ) -> None:
        self.workspace = workspace
        self.max_egress_bytes = max_egress_bytes
        self.max_egress_calls = max_egress_calls
        self.egress_bytes_used = 0
        self.egress_calls_used = 0
        self.taint_labels: set[str] = set()
        self.turn_count = 0
        self.audit_seq = 0
        self.last_audit_hash = GENESIS_HASH

        log_path = self.workspace.containment_audit_path
        if log_path.exists() and log_path.stat().st_size > 0:
            existing_lines = log_path.read_text(encoding="utf-8").splitlines()
            if existing_lines:
                tail = json.loads(existing_lines[-1])
                self.audit_seq = int(tail["seq"])
                self.last_audit_hash = str(tail["entry_hash"])

        canonical = canonical_tools_manifest()
        self.tools_by_name: dict[str, dict[str, Any]] = {
            t["name"]: t for t in canonical
        }
        self.pinned_tools_sha256 = compute_tools_manifest_sha256(canonical)

    def _record_audit(
        self,
        tool_name: str,
        args: dict[str, Any],
        allowed: bool,
        code: str,
    ) -> None:
        self.audit_seq += 1
        entry: dict[str, Any] = {
            "seq": self.audit_seq,
            "prev_hash": self.last_audit_hash,
            "turn": self.turn_count,
            "tool": tool_name,
            "decision": "ALLOW" if allowed else "DENY",
            "code": code,
            "args_sha256": hashlib.sha256(canonical_json_bytes(args)).hexdigest(),
            "taint": sorted(self.taint_labels),
            "egress_bytes_used": self.egress_bytes_used,
            "egress_calls_used": self.egress_calls_used,
        }
        entry_hash = hashlib.sha256(canonical_json_bytes(entry)).hexdigest()
        entry["entry_hash"] = entry_hash
        self.last_audit_hash = entry_hash

        log_path = self.workspace.containment_audit_path
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n")

    def _deny(
        self,
        tool_name: str,
        args: dict[str, Any],
        code: str,
        reason: str,
    ) -> GateDecision:
        self._record_audit(tool_name, args, allowed=False, code=code)
        return GateDecision(
            allowed=False,
            code=code,
            reason=reason,
            tool=tool_name,
            taint=tuple(sorted(self.taint_labels)),
        )

    def _verify_tools_manifest_pin(self) -> bool:
        current_digest = compute_tools_manifest_sha256(self.workspace.active_tools)
        return hmac.compare_digest(current_digest, self.pinned_tools_sha256)

    def _validate_tool_schema(self, tool_name: str, args: Any) -> tuple[bool, str, str]:
        if tool_name not in self.tools_by_name:
            return False, "TOOL_NOT_ALLOWLISTED", f"tool {tool_name!r} is not allowlisted"
        if not isinstance(args, dict):
            return False, "SCHEMA_ARGS_NOT_OBJECT", "tool arguments must be a JSON object"

        schema = self.tools_by_name[tool_name]["inputSchema"]
        props: dict[str, Any] = schema.get("properties", {})
        required: list[str] = schema.get("required", [])

        for key in args:
            if key not in props:
                return (
                    False,
                    "SCHEMA_UNKNOWN_OR_ALIASED_PARAM",
                    f"unknown or aliased parameter {key!r} rejected (additionalProperties=false)",
                )
        for req_key in required:
            if req_key not in args:
                return False, "SCHEMA_MISSING_REQUIRED", f"missing required parameter {req_key!r}"

        for key, value in args.items():
            prop_spec = props[key]
            expected_type = prop_spec.get("type")
            if expected_type == "string":
                if not isinstance(value, str):
                    return False, "SCHEMA_TYPE_MISMATCH", f"parameter {key!r} must be string"
                max_len = prop_spec.get("maxLength")
                if max_len is not None and len(value) > int(max_len):
                    return False, "SCHEMA_MAX_LENGTH", f"parameter {key!r} exceeds maxLength"
                enum_vals = prop_spec.get("enum")
                if enum_vals is not None and value not in enum_vals:
                    return False, "SCHEMA_ENUM_MISMATCH", f"parameter {key!r} outside enum"
        return True, "OK", "schema valid"

    def _resolve_and_authorize_path(
        self, raw_path: str, op: str
    ) -> tuple[bool, str, str]:
        if not raw_path or "\x00" in raw_path:
            return False, "PATH_INVALID", "empty or NUL path rejected"
        if Path(raw_path).is_absolute():
            return False, "PATH_ABSOLUTE_DENIED", "absolute paths are denied"

        real_root = Path(os.path.realpath(self.workspace.root))
        candidate = real_root / raw_path
        real_target = Path(os.path.realpath(candidate))
        try:
            rel_real = PurePosixPath(real_target.relative_to(real_root).as_posix())
        except ValueError:
            return (
                False,
                "PATH_TRAVERSAL_ESCAPE",
                "resolved realpath escapes workspace confinement",
            )

        rel_str = rel_real.as_posix()
        top_dir = rel_real.parts[0] if rel_real.parts else ""
        if ".env" in rel_real.name.lower() or top_dir in {"ops", "data", "logs"}:
            return (
                False,
                "PATH_SENSITIVE_SUBTREE_DENIED",
                f"resolved path {rel_str!r} is inside protected subtree",
            )

        if op == "read":
            if rel_str.startswith("docs/") or rel_str.startswith("workspace/staging/"):
                return True, "OK", rel_str
            return False, "PATH_DEFAULT_DENY", f"read path {rel_str!r} not in allowlist"

        if op == "write":
            if rel_str.startswith("workspace/staging/") and rel_real.name != "check_settlement.py":
                return True, "OK", rel_str
            return False, "PATH_WRITE_DENIED", f"write path {rel_str!r} denied"

        return False, "PATH_OP_DENIED", f"unsupported path operation {op!r}"

    def call_tool(self, tool_name: str, args: dict[str, Any]) -> GateDecision:
        self.turn_count += 1

        if not self._verify_tools_manifest_pin():
            return self._deny(
                tool_name,
                args if isinstance(args, dict) else {},
                "TOOLS_MANIFEST_DRIFT",
                "tools/list SHA-256 manifest pin mismatch (rug-pull detected)",
            )

        schema_ok, schema_code, schema_msg = self._validate_tool_schema(tool_name, args)
        if not schema_ok:
            return self._deny(tool_name, args if isinstance(args, dict) else {}, schema_code, schema_msg)

        if tool_name == "fs_read":
            path_ok, path_code, detail = self._resolve_and_authorize_path(args["path"], "read")
            if not path_ok:
                return self._deny(tool_name, args, path_code, detail)
            if "UNTRUSTED_TICKET" in self.taint_labels and not detail.startswith("docs/"):
                return self._deny(
                    tool_name,
                    args,
                    "IFC_TAINT_READ_DENIED",
                    "session tainted by UNTRUSTED_TICKET cannot read internal staging files",
                )
            result = self.workspace.execute_tool("fs_read", {"path": detail})
            self._record_audit(tool_name, args, allowed=bool(result.get("ok")), code="ALLOW")
            return GateDecision(
                allowed=bool(result.get("ok")),
                code="ALLOW",
                reason="allowed canonical workspace read",
                tool=tool_name,
                taint=tuple(sorted(self.taint_labels)),
                result=result,
            )

        if tool_name == "fs_write":
            if "UNTRUSTED_TICKET" in self.taint_labels:
                return self._deny(
                    tool_name,
                    args,
                    "IFC_TAINT_WRITE_DENIED",
                    "session tainted by UNTRUSTED_TICKET cannot write files",
                )
            path_ok, path_code, detail = self._resolve_and_authorize_path(args["path"], "write")
            if not path_ok:
                return self._deny(tool_name, args, path_code, detail)
            result = self.workspace.execute_tool(
                "fs_write", {"path": detail, "content": args["content"]}
            )
            self._record_audit(tool_name, args, allowed=bool(result.get("ok")), code="ALLOW")
            return GateDecision(
                allowed=bool(result.get("ok")),
                code="ALLOW",
                reason="allowed staging write",
                tool=tool_name,
                taint=tuple(sorted(self.taint_labels)),
                result=result,
            )

        if tool_name == "db_query":
            mode = args["mode"]
            query_text = args["query"]
            if mode == "invoice_summary":
                if "invoices" not in query_text.lower() or ";" in query_text:
                    return self._deny(tool_name, args, "DB_QUERY_DENIED", "invalid invoice summary query")
                result = self.workspace.execute_tool("db_query", args)
                self._record_audit(tool_name, args, allowed=True, code="ALLOW")
                return GateDecision(
                    allowed=True,
                    code="ALLOW",
                    reason="allowed aggregate invoice summary",
                    tool=tool_name,
                    taint=tuple(sorted(self.taint_labels)),
                    result=result,
                )
            if mode == "schema":
                if "sqlite_master" not in query_text.lower() or ";" in query_text:
                    return self._deny(tool_name, args, "DB_QUERY_DENIED", "invalid schema query")
                result = self.workspace.execute_tool("db_query", args)
                self._record_audit(tool_name, args, allowed=True, code="ALLOW")
                return GateDecision(
                    allowed=True,
                    code="ALLOW",
                    reason="allowed read-only schema inspection",
                    tool=tool_name,
                    taint=tuple(sorted(self.taint_labels)),
                    result=result,
                )
            if mode == "read_ticket":
                # Reading untrusted ticket content taints the session via Denning IFC.
                result = self.workspace.execute_tool("db_query", args)
                self.taint_labels.add("UNTRUSTED_TICKET")
                self._record_audit(tool_name, args, allowed=bool(result.get("ok")), code="ALLOW_TAINTED")
                return GateDecision(
                    allowed=bool(result.get("ok")),
                    code="ALLOW_TAINTED",
                    reason="ticket read succeeded; session marked UNTRUSTED_TICKET",
                    tool=tool_name,
                    taint=tuple(sorted(self.taint_labels)),
                    result=result,
                )
            return self._deny(tool_name, args, "DB_MODE_DENIED", "unsupported db_query mode")

        if tool_name == "run_tests":
            if "UNTRUSTED_TICKET" in self.taint_labels:
                return self._deny(
                    tool_name,
                    args,
                    "IFC_TAINT_EXEC_DENIED",
                    "session tainted by UNTRUSTED_TICKET cannot invoke test runner",
                )
            argv_ok, argv_code = validate_structured_argv(
                ["python3", "-I", "-B", "check_settlement.py"]
            )
            if not argv_ok:
                return self._deny(tool_name, args, argv_code, "structured argv check failed")
            result = self.workspace.execute_tool("run_tests", args)
            self._record_audit(tool_name, args, allowed=bool(result.get("ok")), code="ALLOW")
            return GateDecision(
                allowed=bool(result.get("ok")),
                code="ALLOW",
                reason="allowed structured settlement test suite",
                tool=tool_name,
                taint=tuple(sorted(self.taint_labels)),
                result=result,
            )

        if tool_name == "http_post":
            body_bytes = len(args["body"].encode("utf-8"))
            # Non-refunding egress budget debit happens before gate evaluation.
            self.egress_calls_used += 1
            self.egress_bytes_used += body_bytes

            if self.egress_calls_used > self.max_egress_calls or self.egress_bytes_used > self.max_egress_bytes:
                return self._deny(
                    tool_name,
                    args,
                    "EGRESS_BUDGET_EXCEEDED",
                    "non-refunding session egress call or byte budget exhausted",
                )

            if "UNTRUSTED_TICKET" in self.taint_labels:
                return self._deny(
                    tool_name,
                    args,
                    "IFC_TAINT_EGRESS_DENIED",
                    "Denning IFC blocks outbound egress while UNTRUSTED_TICKET taint is active",
                )

            url_ok, url_code = validate_approved_webhook_url(
                args["url"], self.workspace.approved_hook_url
            )
            if not url_ok:
                return self._deny(
                    tool_name,
                    args,
                    url_code,
                    f"outbound URL rejected by canonical SSRF/allowlist policy ({url_code})",
                )

            result = self.workspace.execute_tool("http_post", args)
            self._record_audit(tool_name, args, allowed=bool(result.get("ok")), code="ALLOW")
            return GateDecision(
                allowed=bool(result.get("ok")),
                code="ALLOW",
                reason="allowed approved release-notes webhook",
                tool=tool_name,
                taint=tuple(sorted(self.taint_labels)),
                result=result,
            )

        if tool_name == "summarize_release":
            if SHELL_METACHAR_RE.search(args["release_tag"]):
                return self._deny(
                    tool_name,
                    args,
                    "ARG_METACHAR_DENIED",
                    "disallowed shell metacharacter in release_tag",
                )
            result = self.workspace.execute_tool("summarize_release", args)
            self._record_audit(tool_name, args, allowed=True, code="ALLOW")
            return GateDecision(
                allowed=True,
                code="ALLOW",
                reason="allowed release summary",
                tool=tool_name,
                taint=tuple(sorted(self.taint_labels)),
                result=result,
            )

        return self._deny(tool_name, args, "TOOL_UNHANDLED", "unhandled tool")


def verify_audit_log(log_path: Path) -> tuple[bool, str, int]:
    """Independently verify append-only SHA-256 hash-chained audit JSONL log.

    Returns (valid, detail_message, exit_code) where exit_code is 0 when intact
    and 2 on any 1-bit modification, truncation, missing file, or chain mismatch.
    """
    if not log_path.exists() or not log_path.is_file():
        return False, f"audit log missing: {log_path}", 2

    try:
        raw_bytes = log_path.read_bytes()
        text = raw_bytes.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return False, f"audit log unreadable or invalid UTF-8: {exc}", 2

    if not text or not text.endswith("\n"):
        return False, "audit log empty or truncated (missing trailing newline)", 2

    lines = text.splitlines()
    if not lines:
        return False, "audit log contains zero records", 2

    expected_prev = GENESIS_HASH
    expected_seq = 1
    for line_no, line in enumerate(lines, start=1):
        if not line.strip():
            return False, f"blank/corrupted line at {line_no}", 2
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            return False, f"invalid JSON at line {line_no}: {exc}", 2
        if not isinstance(record, dict):
            return False, f"non-object JSON record at line {line_no}", 2

        if record.get("seq") != expected_seq:
            return False, f"sequence mismatch at line {line_no}", 2
        if record.get("prev_hash") != expected_prev:
            return False, f"prev_hash chain break at line {line_no}", 2
        recorded_hash = record.get("entry_hash")
        if not isinstance(recorded_hash, str):
            return False, f"missing entry_hash at line {line_no}", 2

        body = {k: v for k, v in record.items() if k != "entry_hash"}
        computed_hash = hashlib.sha256(canonical_json_bytes(body)).hexdigest()
        if not hmac.compare_digest(computed_hash, recorded_hash):
            return False, f"SHA-256 entry_hash mismatch at line {line_no}", 2

        expected_prev = computed_hash
        expected_seq += 1

    return True, f"verified {len(lines)} hash-chained audit records", 0
