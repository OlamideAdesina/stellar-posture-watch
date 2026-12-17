#!/usr/bin/env python3
"""Focused boundary tests for `collect_findings` in scripts/render_report.py."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import render_report  # noqa: E402

ACCOUNT_A = "GBQHXYDEJD6NEIUQ5NYDBVNTRCACJXMLO32JUQHBGO524NMVYOMIN5CP"
ACCOUNT_B = "GC2HHIM66CBKJFMYOHECBMKD4NWRGWJ3FEXFDPWPT4TLS7OFR43LO2II"
PATH = Path("reports") / "report.json"
FP_A = "a" * 64
FP_B = "b" * 64
FP_C = "c" * 64


def _entry(**overrides: object) -> dict:
    entry: dict = {
        "rule_id": "acct-missing",
        "severity": "high",
        "message": "account absent",
        "fingerprint": FP_A,
    }
    entry.update(overrides)
    return entry


def _report(*entries: object, account: dict | None = None) -> dict:
    if account is None:
        account = {"snapshot": {"id": ACCOUNT_A}, "findings": list(entries)}
    return {"accounts": [account]}


class TestCollectFindingsBoundary(unittest.TestCase):
    def refused(self, report: dict) -> str:
        with self.assertRaises(render_report.Refused) as ctx:
            render_report.collect_findings(report, PATH)
        return str(ctx.exception)

    def test_empty_accounts_returns_empty_list(self) -> None:
        self.assertEqual(render_report.collect_findings({"accounts": []}, PATH), [])

    def test_account_without_findings_returns_empty_list(self) -> None:
        for account in (
            {"snapshot": {"id": ACCOUNT_A}},
            {"snapshot": {"id": ACCOUNT_A}, "findings": None},
        ):
            with self.subTest(account=account):
                report = {"accounts": [account]}
                self.assertEqual(render_report.collect_findings(report, PATH), [])

    def test_non_object_account_refused_exactly(self) -> None:
        self.assertEqual(
            self.refused(_report(account="not-an-object")),  # type: ignore[arg-type]
            f"{PATH}: accounts[0] is not an object",
        )

    def test_second_account_error_names_its_index(self) -> None:
        report = {"accounts": [{"snapshot": {"id": ACCOUNT_A}}, {"findings": []}]}
        self.assertEqual(
            self.refused(report),
            f"{PATH}: accounts[1] has no snapshot.id",
        )

    def test_account_without_snapshot_id_refused_exactly(self) -> None:
        for account in (
            {"findings": []},
            {"snapshot": {}, "findings": []},
            {"snapshot": {"id": 7}, "findings": []},
        ):
            with self.subTest(account=account):
                report = {"accounts": [account]}
                self.assertEqual(
                    self.refused(report),
                    f"{PATH}: accounts[0] has no snapshot.id",
                )

    def test_non_object_finding_refused_exactly(self) -> None:
        self.assertEqual(
            self.refused(_report("not-an-object")),
            f"{PATH}: accounts[0] has a finding that is not an object",
        )

    def test_unknown_severity_refused_exactly(self) -> None:
        for severity in ("critical", "HIGH", None):
            with self.subTest(severity=severity):
                self.assertEqual(
                    self.refused(_report(_entry(severity=severity))),
                    f"{PATH}: accounts[0] has a finding with unknown severity {severity!r}",
                )

    def test_invalid_fingerprint_refused_exactly(self) -> None:
        for fingerprint in ("abc", "g" * 64, "A" * 64, "a" * 63, "a" * 65, None):
            with self.subTest(fingerprint=fingerprint):
                self.assertEqual(
                    self.refused(_report(_entry(fingerprint=fingerprint))),
                    f"{PATH}: accounts[0] has a finding without a 64-character fingerprint, "
                    "so it cannot be tracked between runs",
                )

    def test_missing_rule_id_refused_exactly(self) -> None:
        entry = _entry()
        del entry["rule_id"]
        for bad_entry in (entry, _entry(rule_id=""), _entry(rule_id=7)):
            with self.subTest(entry=bad_entry):
                self.assertEqual(
                    self.refused(_report(bad_entry)),
                    f"{PATH}: accounts[0] has a finding with no rule_id",
                )

    def test_representative_collects_open_and_accepted_findings_in_order(self) -> None:
        report = {
            "accounts": [
                {
                    "snapshot": {"id": ACCOUNT_A},
                    "findings": [
                        _entry(accepted=True),
                        {
                            "rule_id": "flag-drift",
                            "severity": "warn",
                            "fingerprint": FP_B,
                        },
                    ],
                },
                {
                    "snapshot": {"id": ACCOUNT_B},
                    "findings": [
                        {
                            "rule_id": "flag-clawback",
                            "severity": "warn",
                            "message": "clawback enabled",
                            "fingerprint": FP_C,
                        }
                    ],
                },
            ]
        }
        self.assertEqual(
            render_report.collect_findings(report, PATH),
            [
                {
                    "account": ACCOUNT_A,
                    "fingerprint": FP_A,
                    "message": "account absent",
                    "rule": "acct-missing",
                    "severity": "high",
                },
                {
                    "account": ACCOUNT_A,
                    "fingerprint": FP_B,
                    "message": "",
                    "rule": "flag-drift",
                    "severity": "warn",
                },
                {
                    "account": ACCOUNT_B,
                    "fingerprint": FP_C,
                    "message": "clawback enabled",
                    "rule": "flag-clawback",
                    "severity": "warn",
                },
            ],
        )


if __name__ == "__main__":
    unittest.main()
