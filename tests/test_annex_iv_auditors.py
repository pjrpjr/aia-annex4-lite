"""Tests for deterministic EU AI Act Annex IV technical documentation section auditors & gap scoring."""

from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path

from adapters.eu_ai_act_annex_iv import (
    ANNEX_IV_AUDIT_SCHEMA,
    ANNEX_IV_REQUIRED_SECTIONS,
    ANNEX_IV_SECTION_SPECS,
    ANNEX_IV_TOTAL_CONTROLS,
    ANNEX_IV_TOTAL_WEIGHT,
    SECTION_AUDITORS,
    audit_annex_iv_documentation,
    audit_section_1_general_description,
    audit_section_2_design_and_development,
    audit_section_3_monitoring_functioning_control,
    audit_section_4_performance_metrics,
    audit_section_5_risk_management_art9,
    audit_section_6_lifecycle_changes,
    audit_section_7_harmonised_standards,
    audit_section_8_eu_doc_copy_annex_v,
    audit_section_9_post_market_monitoring_art72,
    build_sample_ai_act_package,
    evaluate_ai_act_package,
    verify_annex_iv_audit_integrity,
    verify_art12_log_chain,
)
from sovereign_core.attest import canonical_json, sha256_hex


class TestAnnexIVSectionAuditors(unittest.TestCase):
    def test_statutory_specs_weights_and_registry_complete(self):
        self.assertEqual(len(ANNEX_IV_SECTION_SPECS), 9)
        self.assertEqual(ANNEX_IV_TOTAL_WEIGHT, 100)
        self.assertEqual(ANNEX_IV_TOTAL_CONTROLS, 23)
        self.assertEqual(tuple(SECTION_AUDITORS.keys()), ANNEX_IV_REQUIRED_SECTIONS)
        expected_funcs = (
            audit_section_1_general_description,
            audit_section_2_design_and_development,
            audit_section_3_monitoring_functioning_control,
            audit_section_4_performance_metrics,
            audit_section_5_risk_management_art9,
            audit_section_6_lifecycle_changes,
            audit_section_7_harmonised_standards,
            audit_section_8_eu_doc_copy_annex_v,
            audit_section_9_post_market_monitoring_art72,
        )
        for sec_id, fn in zip(ANNEX_IV_REQUIRED_SECTIONS, expected_funcs):
            self.assertIs(SECTION_AUDITORS[sec_id], fn)

    def test_all_nine_section_auditors_pass_independently_on_valid_package(self):
        pkg = build_sample_ai_act_package()
        log_check = verify_art12_log_chain(pkg["art12_event_logs"])
        self.assertTrue(log_check["valid"])

        total_earned = 0.0
        total_controls = 0
        for spec in ANNEX_IV_SECTION_SPECS:
            res = SECTION_AUDITORS[spec.section_id](pkg, log_check=log_check)
            self.assertTrue(res["passed"], f"{spec.section_id} failed: {res['gaps']}")
            self.assertEqual(res["status"], "PASS")
            self.assertEqual(res["completeness_pct"], 100.0)
            self.assertEqual(res["earned_points"], float(spec.weight))
            self.assertEqual(res["gap_points"], 0.0)
            self.assertEqual(res["controls_verified_cnt"], len(spec.required_controls))
            self.assertEqual(res["gaps"], [])
            total_earned += res["earned_points"]
            total_controls += res["controls_verified_cnt"]

        self.assertEqual(total_earned, 100.0)
        self.assertEqual(total_controls, ANNEX_IV_TOTAL_CONTROLS)

    def test_full_audit_is_strictly_deterministic_and_byte_identical(self):
        pkg_a = build_sample_ai_act_package()
        # Reorder keys in annex_iv_sections and evidence to verify canonical determinism
        pkg_b = copy.deepcopy(pkg_a)
        pkg_b["annex_iv_sections"] = dict(reversed(list(pkg_b["annex_iv_sections"].items())))
        for sec in pkg_b["annex_iv_sections"].values():
            sec["evidence"] = dict(reversed(list(sec["evidence"].items())))

        log_a = verify_art12_log_chain(pkg_a["art12_event_logs"])
        log_b = verify_art12_log_chain(pkg_b["art12_event_logs"])
        audit_a = audit_annex_iv_documentation(pkg_a, log_check=log_a)
        audit_b = audit_annex_iv_documentation(pkg_b, log_check=log_b)

        self.assertEqual(audit_a["schema"], ANNEX_IV_AUDIT_SCHEMA)
        self.assertTrue(audit_a["all_sections_pass"])
        self.assertEqual(audit_a["readiness_grade"], "SEAL_READY")
        self.assertEqual(audit_a["completeness_score"], 100.0)
        self.assertEqual(audit_a["gap_score"], 0.0)
        self.assertEqual(audit_a["gap_cnt"], 0)
        self.assertEqual(audit_a["report_sha256"], audit_b["report_sha256"])
        self.assertEqual(canonical_json(audit_a), canonical_json(audit_b))

        ok, reason = verify_annex_iv_audit_integrity(audit_a)
        self.assertTrue(ok, reason)

    def test_gap_scoring_arithmetic_across_missing_sections_and_controls(self):
        # 1. Remove one single section (Section 5: weight 14, 3 controls)
        pkg = build_sample_ai_act_package(fail_mode="missing_annex_iv")
        ev = evaluate_ai_act_package(pkg)
        audit = ev["annex_iv_audit"]
        self.assertFalse(ev["ai_act_pass"])
        self.assertFalse(audit["all_sections_pass"])
        self.assertEqual(audit["sections_passed_cnt"], 8)
        self.assertEqual(audit["controls_verified_cnt"], ANNEX_IV_TOTAL_CONTROLS - 3)
        self.assertEqual(audit["completeness_score"], 86.0)
        self.assertEqual(audit["gap_score"], 14.0)
        self.assertEqual(audit["readiness_grade"], "NONCOMPLIANT_GAPS")
        self.assertEqual(audit["sections"]["5_risk_management_art9"]["status"], "MISSING")
        self.assertEqual(audit["sections"]["5_risk_management_art9"]["gap_points"], 14.0)

        # 2. Remove one single control in Section 2 (weight 16, 9 total checks -> 8/9 earned)
        pkg_ctrl = build_sample_ai_act_package(fail_mode="missing_evidence_control")
        ev_ctrl = evaluate_ai_act_package(pkg_ctrl)
        audit_ctrl = ev_ctrl["annex_iv_audit"]
        self.assertFalse(ev_ctrl["ai_act_pass"])
        self.assertEqual(audit_ctrl["sections_passed_cnt"], 8)
        self.assertEqual(audit_ctrl["controls_verified_cnt"], ANNEX_IV_TOTAL_CONTROLS - 1)
        sec2 = audit_ctrl["sections"]["2_design_and_development"]
        self.assertFalse(sec2["passed"])
        self.assertEqual(sec2["status"], "INCOMPLETE")
        self.assertEqual(sec2["earned_points"], round(16 * 8 / 9, 2))
        self.assertEqual(sec2["gap_points"], round(16 - sec2["earned_points"], 2))
        self.assertEqual(audit_ctrl["completeness_score"], round(84.0 + sec2["earned_points"], 2))
        self.assertEqual(audit_ctrl["gap_score"], round(100.0 - audit_ctrl["completeness_score"], 2))
        self.assertTrue(
            any(
                g["control_id"] == "training_validation_data_governance_art10"
                and g["code"] == "ANNEX_IV_MISSING_EVIDENCE_CONTROL"
                for g in audit_ctrl["gaps"]
            )
        )

        # 3. Remove all sections -> 0.00 completeness, 100.00 gap, CRITICAL_DEFICIENCY
        pkg_empty = build_sample_ai_act_package()
        pkg_empty["annex_iv_sections"] = {}
        audit_empty = audit_annex_iv_documentation(pkg_empty)
        self.assertEqual(audit_empty["completeness_score"], 0.0)
        self.assertEqual(audit_empty["gap_score"], 100.0)
        self.assertEqual(audit_empty["readiness_grade"], "CRITICAL_DEFICIENCY")
        self.assertEqual(audit_empty["sections_passed_cnt"], 0)
        self.assertEqual(audit_empty["controls_verified_cnt"], 0)

    def test_inline_content_and_disk_artifact_sha256_verification(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            art_file = root / "annex_iv" / "sec1_intended_purpose.txt"
            art_file.parent.mkdir(parents=True, exist_ok=True)
            file_body = b"EuroCredit v3.2.1 Intended Purpose Specification (Regulation EU 2024/1689 Annex IV(1)(a))\n"
            art_file.write_bytes(file_body)
            file_sha = sha256_hex(file_body)

            inline_text = "Article 10 Training & Validation Dataset Datasheet v3.2.1 — 2.4M loans, bias audit PASS."
            inline_sha = sha256_hex(inline_text.encode("utf-8"))

            pkg = build_sample_ai_act_package()
            ctrl1 = pkg["annex_iv_sections"]["1_general_description"]["evidence"]["intended_purpose_and_version"]
            ctrl1["artifact_path"] = "annex_iv/sec1_intended_purpose.txt"
            ctrl1["sha256"] = file_sha

            ctrl2 = pkg["annex_iv_sections"]["2_design_and_development"]["evidence"]["training_validation_data_governance_art10"]
            ctrl2["content"] = inline_text
            ctrl2["sha256"] = inline_sha

            ev_ok = evaluate_ai_act_package(pkg, evidence_root=root)
            self.assertTrue(ev_ok["ai_act_pass"], ev_ok["blockers"])
            self.assertEqual(ev_ok["completeness_score"], 100.0)

            # Mutate the on-disk file by 1 byte -> must fail closed with ARTIFACT_SHA256_MISMATCH
            art_file.write_bytes(file_body + b"X")
            ev_tampered = evaluate_ai_act_package(pkg, evidence_root=root)
            self.assertFalse(ev_tampered["ai_act_pass"])
            self.assertEqual(ev_tampered["annex_iv_audit"]["sections"]["1_general_description"]["status"], "FAILED_INTEGRITY")
            self.assertTrue(
                any(g["code"] == "ANNEX_IV_EVIDENCE_ARTIFACT_SHA256_MISMATCH" for g in ev_tampered["gaps"])
            )

            # Empty (0-byte) artifact file -> must fail closed with ARTIFACT_FILE_EMPTY
            art_file.write_bytes(b"")
            ev_zero = evaluate_ai_act_package(pkg, evidence_root=root)
            self.assertFalse(ev_zero["ai_act_pass"])
            self.assertTrue(
                any(g["code"] == "ANNEX_IV_EVIDENCE_ARTIFACT_FILE_EMPTY" for g in ev_zero["gaps"])
            )

            # Path traversal attempt -> must fail closed with ARTIFACT_PATH_TRAVERSAL_REJECTED
            ctrl1["artifact_path"] = "../outside_secret.txt"
            ev_trav = evaluate_ai_act_package(pkg, evidence_root=root)
            self.assertFalse(ev_trav["ai_act_pass"])
            self.assertTrue(
                any(g["code"] == "ANNEX_IV_EVIDENCE_ARTIFACT_PATH_TRAVERSAL_REJECTED" for g in ev_trav["gaps"])
            )

    def test_unknown_annex_iv_section_key_recorded_as_warning(self):
        pkg = build_sample_ai_act_package()
        pkg["annex_iv_sections"]["10_extra_unlisted"] = {"summary": "Extra appendix notes", "sha256": sha256_hex(b"extra")}
        ev = evaluate_ai_act_package(pkg)
        self.assertTrue(ev["ai_act_pass"])
        self.assertIn("ANNEX_IV_UNKNOWN_SECTION_KEY:10_extra_unlisted", ev["warnings"])


if __name__ == "__main__":
    unittest.main()
