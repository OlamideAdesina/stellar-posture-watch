#!/usr/bin/env python3
"""Focused boundary tests for `split_accepted` in scripts/render_report.py."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import render_report  # noqa: E402

ACCOUNT_A = "GBQHXYDEJD6NEIUQ5NYDBVNTRCACJXMLO32JUQHBGO524NMVYOMIN5CP"
ACCOUNT_B = "GC2HHIM66CBKJFMYOHECBMKD4NWRGWJ3FEXFDPWPT4TLS7OFR43LO2II"
FP_A = "a" * 64
FP_B = "b" * 64
FP_C = "c" * 64
FP_D = "d" * 64


def _finding(account: str, fingerprint: str, rule: str = "acct-missing") -> dict:
    return {
        "account": account,
        "fingerprint": fingerprint,
        "message": "finding message",
        "rule": rule,
        "severity": "high",
    }


class TestSplitAcceptedBoundary(unittest.TestCase):
    def test_empty_report_and_empty_findings_return_empty_lists(self) -> None:
        self.assertEqual(render_report.split_accepted({"accounts": []}, []), ([], []))

    def test_missing_or_empty_findings_leaves_all_findings_open(self) -> None:
        report = {
            "accounts": [
                {"snapshot": {"id": ACCOUNT_A}},
                {"snapshot": {"id": ACCOUNT_B}, "findings": []},
            ]
        }
        finding = _finding(ACCOUNT_A, FP_A)
        open_only, accepted = render_report.split_accepted(report, [finding])
        self.assertEqual(open_only, [finding])
        self.assertEqual(accepted, [])

    def test_accepted_flag_must_be_true_boolean(self) -> None:
        report = {
            "accounts": [
                {
                    "snapshot": {"id": ACCOUNT_A},
                    "findings": [
                        {"fingerprint": FP_A, "accepted": 1},
                        {"fingerprint": FP_B, "accepted": "true"},
                        {"fingerprint": FP_C, "accepted": None},
                    ],
                }
            ]
        }
        findings = [
            _finding(ACCOUNT_A, FP_A),
            _finding(ACCOUNT_B, FP_B),
            _finding(ACCOUNT_A, FP_C),
        ]
        open_only, accepted = render_report.split_accepted(report, findings)
        self.assertEqual(open_only, findings)
        self.assertEqual(accepted, [])

    def test_non_dict_entries_are_ignored(self) -> None:
        report = {
            "accounts": [
                {
                    "snapshot": {"id": ACCOUNT_A},
                    "findings": [
                        None,
                        "not-an-object",
                        {"fingerprint": FP_A, "accepted": True},
                    ],
                }
            ]
        }
        finding = _finding(ACCOUNT_A, FP_A)
        open_only, accepted = render_report.split_accepted(report, [finding])
        self.assertEqual(open_only, [])
        self.assertEqual(accepted, [finding])

    def test_accepted_entry_without_fingerprint_cannot_match_a_finding(self) -> None:
        report = {
            "accounts": [
                {
                    "snapshot": {"id": ACCOUNT_A},
                    "findings": [{"accepted": True}],
                }
            ]
        }
        finding = _finding(ACCOUNT_A, FP_A)
        open_only, accepted = render_report.split_accepted(report, [finding])
        self.assertEqual(open_only, [finding])
        self.assertEqual(accepted, [])

    def test_accepted_flag_on_duplicate_fingerprint_marks_all_matching_open(self) -> None:
        report = {
            "accounts": [
                {
                    "snapshot": {"id": ACCOUNT_A},
                    "findings": [{"fingerprint": FP_A, "accepted": True}],
                }
            ]
        }
        findings = [_finding(ACCOUNT_A, FP_A), _finding(ACCOUNT_B, FP_A)]
        open_only, accepted = render_report.split_accepted(report, findings)
        self.assertEqual(open_only, [])
        self.assertEqual(accepted, findings)

    def test_representative_mixed_findings_split_preserving_order(self) -> None:
        report = {
            "accounts": [
                {
                    "snapshot": {"id": ACCOUNT_A},
                    "findings": [
                        {"fingerprint": FP_A, "accepted": True},
                        {"fingerprint": FP_B, "accepted": False},
                    ],
                },
                {
                    "snapshot": {"id": ACCOUNT_B},
                    "findings": [
                        {"fingerprint": FP_C, "accepted": True},
                        {"fingerprint": FP_D},
                    ],
                },
            ]
        }
        findings = [
            _finding(ACCOUNT_B, FP_B, "flag-drift"),
            _finding(ACCOUNT_A, FP_A),
            _finding(ACCOUNT_B, FP_C, "flag-drift"),
            _finding(ACCOUNT_A, FP_D, "flag-drift"),
        ]
        open_only, accepted = render_report.split_accepted(report, findings)
        self.assertEqual(open_only, [findings[0], findings[3]])
        self.assertEqual(accepted, [findings[1], findings[2]])


if __name__ == "__main__":
    unittest.main()
