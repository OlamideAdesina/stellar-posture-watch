#!/usr/bin/env python3
"""Focused boundary tests for `encode_state` in scripts/render_report.py."""

from __future__ import annotations

import base64
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import render_report  # noqa: E402

ACCOUNT_A = "GBQHXYDEJD6NEIUQ5NYDBVNTRCACJXMLO32JUQHBGO524NMVYOMIN5CP"
ACCOUNT_B = "GC2HHIM66CBKJFMYOHECBMKD4NWRGWJ3FEXFDPWPT4TLS7OFR43LO2II"
FINDING_A = {
    "account": ACCOUNT_A,
    "fingerprint": "b" * 64,
    "message": "flag changed",
    "rule": "flag-drift",
    "severity": "warn",
}
FINDING_B = {
    "account": ACCOUNT_B,
    "fingerprint": "a" * 64,
    "message": "account missing",
    "rule": "acct-missing",
    "severity": "high",
}
EXPECTED_B_PAYLOAD = (
    '[{"account":"GC2HHIM66CBKJFMYOHECBMKD4NWRGWJ3FEXFDPWPT4TLS7OFR43LO2II",'
    '"fingerprint":"' + "a" * 64 + '","message":"account missing",'
    '"rule":"acct-missing","severity":"high"}]'
)
EXPECTED_AB_PAYLOAD = (
    '[{"account":"GC2HHIM66CBKJFMYOHECBMKD4NWRGWJ3FEXFDPWPT4TLS7OFR43LO2II",'
    '"fingerprint":"' + "a" * 64 + '","message":"account missing",'
    '"rule":"acct-missing","severity":"high"},'
    '{"account":"GBQHXYDEJD6NEIUQ5NYDBVNTRCACJXMLO32JUQHBGO524NMVYOMIN5CP",'
    '"fingerprint":"' + "b" * 64 + '","message":"flag changed",'
    '"rule":"flag-drift","severity":"warn"}]'
)


def _encoded(payload: str) -> str:
    return base64.urlsafe_b64encode(payload.encode()).decode().rstrip("=")


def _decoded(encoded: str) -> list:
    padding = "=" * (-len(encoded) % 4)
    return json.loads(base64.urlsafe_b64decode(encoded + padding))


def _generated(index: int, message: str) -> dict:
    return {
        "account": ACCOUNT_A,
        "fingerprint": f"{index:064x}",
        "message": message,
        "rule": "flag-drift",
        "severity": "warn",
    }


class TestEncodeStateBoundary(unittest.TestCase):
    def test_empty_list_returns_empty_array_payload_and_zero_dropped(self) -> None:
        self.assertEqual(render_report.encode_state([]), ("W10", 0))

    def test_zero_budget_returns_empty_array_payload_and_counts_all_dropped(self) -> None:
        self.assertEqual(render_report.encode_state([FINDING_A, FINDING_B], 0), ("W10", 2))

    def test_budget_one_keeps_lowest_fingerprint_and_counts_dropped(self) -> None:
        self.assertEqual(
            render_report.encode_state([FINDING_A, FINDING_B], 1),
            (_encoded(EXPECTED_B_PAYLOAD), 1),
        )

    def test_finding_larger_than_marker_budget_is_dropped_to_empty_state(self) -> None:
        oversized = {**FINDING_A, "message": "x" * 16000}
        self.assertEqual(render_report.encode_state([oversized]), ("W10", 1))

    def test_marker_budget_shrinks_by_block_and_drops_tail_findings(self) -> None:
        findings = [_generated(index, "x" * 2600) for index in range(9)]
        encoded, dropped = render_report.encode_state(findings)
        self.assertEqual(dropped, 4)
        self.assertEqual(_decoded(encoded), findings[:5])
        marker = f"{render_report.MARKER_PREFIX}{encoded}{render_report.MARKER_SUFFIX}"
        self.assertLessEqual(len(marker), render_report.MAX_MARKER_CHARS)

    def test_representative_sorts_by_fingerprint_and_encodes_all(self) -> None:
        expected = (_encoded(EXPECTED_AB_PAYLOAD), 0)
        self.assertEqual(render_report.encode_state([FINDING_A, FINDING_B]), expected)
        self.assertEqual(render_report.encode_state([FINDING_A, FINDING_B], 2), expected)
        self.assertEqual(_decoded(expected[0]), [FINDING_B, FINDING_A])


if __name__ == "__main__":
    unittest.main()
