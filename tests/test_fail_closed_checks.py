"""Fail-closed missing-evidence, anti-bypass, and statutory enforcement tests."""

from __future__ import annotations

import copy
import math
import tempfile
import unittest
from pathlib import Path

from adapters.eu_ai_act_annex_iv import (
    ANNEX_IV_REQUIRED_SECTIONS,
    ANNEX_IV_SECTION_SPECS,
    ART5_PROHIBITED_PRACTICES,
    build_sample_ai_act_package,
    evaluate_ai_act_package,
    seal_ai_act_attestation,
    verify_art12_log_chain,
)
from sovereign_core.attest import sha256_hex


class TestFailClosedChecks(unittest.TestCase):
    def _assert_fail_closed_no_seal(self, pkg, expected_substring: str | None = None):
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            ledger = tp / "ledger.jsonl"
            res = seal_ai_act_attestation(
                pkg,
                provider_key_dir=tp / "provider",
                assessor_key_dir=tp / "assessor",
                ledger_path=ledger,
                deterministic_tsq=True,
            )
            self.assertFalse(res["ai_act_pass"])
            self.assertEqual(res["verdict"], "BLOCK_EU_AI_ACT_NONCOMPLIANT")
            self.assertEqual(res["exit_code"], 2)
            self.assertIsNone(res["certificate"])
            self.assertIsNone(res["sealed_report"])
            self.assertIsNone(res["ledger_record"])
            self.assertFalse(ledger.exists(), "Failed evaluation must never append to compliance ledger")
            self.assertGreater(len(res["evaluation"]["blockers"]), 0)
            if expected_substring is not None:
                combined = " | ".join(res["evaluation"]["blockers"]) + " | " + " | ".join(
                    g["code"] for g in res["evaluation"]["gaps"]
                )
                self.assertIn(expected_substring, combined)
            return res

    def test_every_individual_annex_iv_section_omission_fails_closed(self):
        for sec_id in ANNEX_IV_REQUIRED_SECTIONS:
            with self.subTest(missing_section=sec_id):
                pkg = build_sample_ai_act_package()
                del pkg["annex_iv_sections"][sec_id]
                res = self._assert_fail_closed_no_seal(pkg, f"ANNEX_IV_SECTION_AUDIT_FAILED:{sec_id}:MISSING")
                self.assertEqual(res["annex_iv_audit"]["sections_passed_cnt"], 8)
                self.assertLess(res["evaluation"]["completeness_score"], 100.0)
                self.assertGreater(res["evaluation"]["gap_score"], 0.0)

    def test_every_individual_required_evidence_control_omission_fails_closed(self):
        for spec in ANNEX_IV_SECTION_SPECS:
            for ctrl in spec.required_controls:
                with self.subTest(section=spec.section_id, missing_control=ctrl.control_id):
                    pkg = build_sample_ai_act_package()
                    del pkg["annex_iv_sections"][spec.section_id]["evidence"][ctrl.control_id]
                    ev = evaluate_ai_act_package(pkg)
                    self.assertFalse(ev["ai_act_pass"])
                    self.assertEqual(ev["exit_code"], 2)
                    self.assertFalse(ev["annex_iv_audit"]["sections"][spec.section_id]["passed"])
                    self.assertLess(ev["completeness_score"], 100.0)
                    self.assertTrue(
                        any(
                            g["section_id"] == spec.section_id
                            and g["control_id"] == ctrl.control_id
                            and g["code"] == "ANNEX_IV_MISSING_EVIDENCE_CONTROL"
                            for g in ev["gaps"]
                        )
                    )

    def test_missing_evidence_map_on_section_fails_closed(self):
        pkg = build_sample_ai_act_package()
        del pkg["annex_iv_sections"]["3_monitoring_functioning_control"]["evidence"]
        self._assert_fail_closed_no_seal(pkg, "ANNEX_IV_MISSING_SECTION_EVIDENCE_MAP")

    def test_placeholder_and_empty_sha256_digests_fail_closed(self):
        bad_digests = [
            ("0" * 64, "PLACEHOLDER_SHA256"),
            ("f" * 64, "PLACEHOLDER_SHA256"),
            ("0123456789abcdef" * 4, "PLACEHOLDER_SHA256"),
            (sha256_hex(b""), "EMPTY_CONTENT_SHA256"),
            ("not-a-hex-digest", "INVALID_SHA256_FORMAT"),
            ("", "MISSING_SHA256"),
            (12345, "INVALID_SHA256_TYPE"),
        ]
        for digest_val, expected_code in bad_digests:
            with self.subTest(digest=digest_val):
                pkg = build_sample_ai_act_package()
                pkg["annex_iv_sections"]["4_performance_metrics"]["sha256"] = digest_val
                ev = evaluate_ai_act_package(pkg)
                self.assertFalse(ev["ai_act_pass"])
                self.assertTrue(any(expected_code in g["code"] for g in ev["gaps"]), ev["gaps"])

    def test_placeholder_and_short_summaries_fail_closed(self):
        bad_summaries = [
            ("", "MISSING_SUMMARY"),
            ("   ", "MISSING_SUMMARY"),
            ("TBD", "PLACEHOLDER_SUMMARY"),
            ("TODO: fill before audit", "PLACEHOLDER_SUMMARY"),
            ("N/A", "PLACEHOLDER_SUMMARY"),
            ("placeholder", "PLACEHOLDER_SUMMARY"),
            ("short txt", "SUMMARY_TOO_SHORT"),
            (None, "INVALID_SUMMARY_TYPE"),
        ]
        for bad_text, expected_code in bad_summaries:
            with self.subTest(summary=bad_text):
                pkg = build_sample_ai_act_package()
                pkg["annex_iv_sections"]["7_harmonised_standards"]["evidence"]["applied_standards_or_common_specs"]["summary"] = bad_text
                ev = evaluate_ai_act_package(pkg)
                self.assertFalse(ev["ai_act_pass"])
                self.assertTrue(any(expected_code in g["code"] for g in ev["gaps"]), ev["gaps"])

    def test_duplicate_section_and_duplicate_control_digests_fail_closed(self):
        pkg_sec = build_sample_ai_act_package(fail_mode="duplicate_section_hash")
        self._assert_fail_closed_no_seal(pkg_sec, "ANNEX_IV_DUPLICATE_SECTION_SHA256")

        pkg_ctrl = build_sample_ai_act_package()
        dup_sha = pkg_ctrl["annex_iv_sections"]["1_general_description"]["evidence"]["intended_purpose_and_version"]["sha256"]
        pkg_ctrl["annex_iv_sections"]["9_post_market_monitoring_art72"]["evidence"]["serious_incident_reporting_art73"]["sha256"] = dup_sha
        self._assert_fail_closed_no_seal(pkg_ctrl, "ANNEX_IV_DUPLICATE_EVIDENCE_SHA256")

    def test_inline_content_hash_mismatch_fails_closed(self):
        pkg = build_sample_ai_act_package(fail_mode="content_hash_mismatch")
        self._assert_fail_closed_no_seal(pkg, "ANNEX_IV_EVIDENCE_CONTENT_SHA256_MISMATCH")

    def test_art5_all_prohibited_practices_and_string_bypass_attempt_fail_closed(self):
        for practice in sorted(ART5_PROHIBITED_PRACTICES):
            with self.subTest(practice=practice):
                pkg = build_sample_ai_act_package()
                pkg["capability_flags"].append(practice)
                ev = evaluate_ai_act_package(pkg)
                self.assertFalse(ev["ai_act_pass"])
                self.assertEqual(ev["payload"]["max_fine_exposure_eur"], 35_000_000)
                self.assertTrue(any(f"ART5_PROHIBITED_AI_PRACTICE:{practice}" in b for b in ev["blockers"]))

        # String instead of list must NEVER bypass Article 5 by iterating characters
        pkg_str = build_sample_ai_act_package()
        pkg_str["capability_flags"] = "social_scoring"
        self._assert_fail_closed_no_seal(pkg_str, "ART5_CAPABILITY_FLAGS_INVALID_TYPE")

    def test_art14_and_art15_type_coercion_and_nan_bypasses_fail_closed(self):
        # String "false" in Python has bool("false") == True — MUST fail closed
        pkg_str_bool = build_sample_ai_act_package()
        pkg_str_bool["art14_human_oversight"]["stop_button_verified"] = "false"
        self._assert_fail_closed_no_seal(pkg_str_bool, "ART14_HUMAN_OVERSIGHT_CONTROLS_INCOMPLETE")

        pkg_str_rob = build_sample_ai_act_package()
        pkg_str_rob["art15_metrics"]["adversarial_robustness_tested"] = "false"
        self._assert_fail_closed_no_seal(pkg_str_rob, "ART15_MISSING_ADVERSARIAL_ROBUSTNESS_TEST")

        # NaN / Inf / out-of-range / string accuracy_score MUST fail closed (NaN < 0.90 is False in Python!)
        for bad_acc in (float("nan"), float("inf"), -0.1, 1.5, "0.99", True, None):
            with self.subTest(accuracy_score=bad_acc):
                pkg = build_sample_ai_act_package()
                pkg["art15_metrics"]["accuracy_score"] = bad_acc
                ev = evaluate_ai_act_package(pkg)
                self.assertFalse(ev["ai_act_pass"])
                self.assertIn("ART15_INVALID_ACCURACY_SCORE", ev["blockers"])
                self.assertTrue(math.isfinite(ev["payload"]["art15_accuracy_score"]))

        # Zero / negative / NaN min_required_accuracy MUST fail closed
        for bad_min in (0.0, -0.5, float("nan"), 1.2, "0.90"):
            with self.subTest(min_required_accuracy=bad_min):
                pkg = build_sample_ai_act_package()
                pkg["art15_metrics"]["min_required_accuracy"] = bad_min
                ev = evaluate_ai_act_package(pkg)
                self.assertFalse(ev["ai_act_pass"])
                self.assertIn("ART15_INVALID_MIN_REQUIRED_ACCURACY", ev["blockers"])

    def test_art19_retention_type_and_threshold_fail_closed(self):
        for bad_ret, expected in (
            (179, "ART19_LOG_RETENTION_TOO_SHORT"),
            (0, "ART19_LOG_RETENTION_TOO_SHORT"),
            (-10, "ART19_LOG_RETENTION_TOO_SHORT"),
            (True, "ART19_LOG_RETENTION_INVALID_OR_MISSING"),
            ("365", "ART19_LOG_RETENTION_INVALID_OR_MISSING"),
            (None, "ART19_LOG_RETENTION_INVALID_OR_MISSING"),
        ):
            with self.subTest(retention=bad_ret):
                pkg = build_sample_ai_act_package()
                pkg["art12_log_retention_days"] = bad_ret
                ev = evaluate_ai_act_package(pkg)
                self.assertFalse(ev["ai_act_pass"])
                self.assertTrue(any(expected in b for b in ev["blockers"]), ev["blockers"])

    def test_art12_log_chain_hardened_fail_closed_checks(self):
        # Non-sequence logs
        bad_seq = verify_art12_log_chain("not-a-list")
        self.assertFalse(bad_seq["valid"])
        self.assertIn("ART12_LOGS_NOT_SEQUENCE", bad_seq["errors"])

        # Duplicate event_id replay
        pkg_dup = build_sample_ai_act_package()
        pkg_dup["art12_event_logs"][1]["event_id"] = pkg_dup["art12_event_logs"][0]["event_id"]
        chk_dup = verify_art12_log_chain(pkg_dup["art12_event_logs"])
        self.assertFalse(chk_dup["valid"])
        self.assertIn("LOG_1_DUPLICATE_event_id", chk_dup["errors"])

        # Non-monotonic timestamp
        pkg_ts = build_sample_ai_act_package()
        pkg_ts["art12_event_logs"][2]["timestamp_utc"] = "2026-11-20T08:00:00Z"
        chk_ts = verify_art12_log_chain(pkg_ts["art12_event_logs"])
        self.assertFalse(chk_ts["valid"])
        self.assertIn("LOG_2_NON_MONOTONIC_TIMESTAMP", chk_ts["errors"])

        # Placeholder model_version_sha256 in log entry
        pkg_ph = build_sample_ai_act_package()
        pkg_ph["art12_event_logs"][0]["model_version_sha256"] = "0" * 64
        chk_ph = verify_art12_log_chain(pkg_ph["art12_event_logs"])
        self.assertFalse(chk_ph["valid"])
        self.assertIn("LOG_0_INVALID_model_version_sha256", chk_ph["errors"])

    def test_cross_article_unmitigated_art9_risk_and_missing_standards_fail_closed(self):
        pkg_risk = build_sample_ai_act_package()
        pkg_risk["art9_risk_register"].append({
            "risk_id": "RSK-HIGH-99",
            "hazard": "Unbounded disparate impact on protected group",
            "mitigated": False,
            "residual_risk": "high",
        })
        self._assert_fail_closed_no_seal(pkg_risk, "ANNEX_IV_SEC5_UNMITIGATED_ART9_RISK")

        pkg_std = build_sample_ai_act_package(fail_mode="missing_standards")
        self._assert_fail_closed_no_seal(pkg_std, "ANNEX_IV_SEC7_MISSING_HARMONISED_STANDARDS_DECL")

        pkg_lc = build_sample_ai_act_package()
        pkg_lc["lifecycle_changes"] = []
        self._assert_fail_closed_no_seal(pkg_lc, "ANNEX_IV_SEC6_INVALID_LIFECYCLE_RECORDS")

    def test_exact_statutory_boundaries_pass_and_one_step_below_fails_closed(self):
        pkg_boundary = build_sample_ai_act_package()
        pkg_boundary["art12_log_retention_days"] = 180
        pkg_boundary["art15_metrics"]["accuracy_score"] = 0.90
        pkg_boundary["art15_metrics"]["min_required_accuracy"] = 0.90
        ev_ok = evaluate_ai_act_package(pkg_boundary)
        self.assertTrue(ev_ok["ai_act_pass"], ev_ok["blockers"])
        self.assertEqual(ev_ok["completeness_score"], 100.0)

        pkg_below_acc = copy.deepcopy(pkg_boundary)
        pkg_below_acc["art15_metrics"]["accuracy_score"] = 0.8999
        self._assert_fail_closed_no_seal(pkg_below_acc, "ART15_ACCURACY_BELOW_THRESHOLD")

    def test_malformed_top_level_package_fails_closed_without_crash(self):
        for bad_pkg in (None, [], "invalid", 42, {}):
            with self.subTest(bad_pkg=type(bad_pkg).__name__):
                ev = evaluate_ai_act_package(bad_pkg)  # type: ignore[arg-type]
                self.assertFalse(ev["ai_act_pass"])
                self.assertEqual(ev["exit_code"], 2)
                self.assertGreater(len(ev["blockers"]), 0)


if __name__ == "__main__":
    unittest.main()
