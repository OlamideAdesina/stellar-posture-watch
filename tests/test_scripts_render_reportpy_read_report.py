#!/usr/bin/env python3
"""Focused boundary tests for `read_report` in scripts/render_report.py."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import render_report  # noqa: E402

REQUIRED_KEYS = ("tool_version", "network", "ledger", "accounts", "exit_code", "limits")
EIGHT_MIB = 8 * 1024 * 1024


def _minimal_report() -> dict:
    return {
        "tool_version": "0.1.0-dev",
        "network": "Test SDF Network ; September 2015",
        "ledger": 1,
        "accounts": [],
        "exit_code": 0,
        "limits": "Gauge reads public ledger state only.",
    }


class TestReadReportBoundary(unittest.TestCase):
    def setUp(self) -> None:
        self._directory = TemporaryDirectory()
        self.tmp = Path(self._directory.name)

    def tearDown(self) -> None:
        self._directory.cleanup()

    def refused(self, path: Path) -> str:
        with self.assertRaises(render_report.Refused) as ctx:
            render_report.read_report(path)
        return str(ctx.exception)

    def test_missing_file_refused_exactly(self) -> None:
        path = self.tmp / "missing.json"
        self.assertEqual(
            self.refused(path),
            f"report {path}: cannot read it (No such file or directory)",
        )

    def test_empty_file_refused_exactly(self) -> None:
        path = self.tmp / "empty.json"
        path.write_bytes(b"")
        self.assertEqual(self.refused(path), f"report {path}: is empty")

    def test_file_over_eight_mib_refused_exactly(self) -> None:
        path = self.tmp / "oversized.json"
        size = EIGHT_MIB + 1
        path.write_bytes(b" " * size)
        self.assertEqual(
            self.refused(path),
            f"report {path}: {size} bytes is over the 8 MiB limit",
        )

    def test_file_exactly_at_eight_mib_limit_is_accepted(self) -> None:
        path = self.tmp / "at-limit.json"
        body = json.dumps(_minimal_report()).encode("utf-8")
        path.write_bytes(body + b" " * (EIGHT_MIB - len(body)))
        self.assertEqual(render_report.read_report(path), _minimal_report())

    def test_invalid_json_refused_exactly(self) -> None:
        path = self.tmp / "invalid.json"
        path.write_text("{not json", encoding="utf-8")
        self.assertEqual(
            self.refused(path),
            f"report {path}: is not valid JSON at line 1",
        )

    def test_top_level_array_refused_exactly(self) -> None:
        path = self.tmp / "array.json"
        path.write_text("[]", encoding="utf-8")
        self.assertEqual(self.refused(path), f"report {path}: the top level is not an object")

    def test_missing_required_field_refused_exactly(self) -> None:
        path = self.tmp / "missing-field.json"
        for key in REQUIRED_KEYS:
            with self.subTest(key=key):
                data = _minimal_report()
                del data[key]
                path.write_text(json.dumps(data), encoding="utf-8")
                self.assertEqual(
                    self.refused(path),
                    f"report {path}: is missing the {key!r} field",
                )

    def test_accounts_not_array_refused_exactly(self) -> None:
        path = self.tmp / "accounts.json"
        data = _minimal_report()
        data["accounts"] = {"id": "not-a-list"}
        path.write_text(json.dumps(data), encoding="utf-8")
        self.assertEqual(self.refused(path), f"report {path}: accounts is not an array")

    def test_representative_valid_report_returns_parsed_object_unchanged(self) -> None:
        path = self.tmp / "report.json"
        data = _minimal_report()
        data["accounts"] = [
            {"snapshot": {"id": "GBQHXYDEJD6NEIUQ5NYDBVNTRCACJXMLO32JUQHBGO524NMVYOMIN5CP"}}
        ]
        data["extra"] = {"nested": [1, 2, 3]}
        path.write_text(json.dumps(data), encoding="utf-8")
        self.assertEqual(render_report.read_report(path), data)


if __name__ == "__main__":
    unittest.main()
