"""Tamper-evident report seal, bilateral Ed25519/RFC 3161, ledger, and CLI verification tests."""

from __future__ import annotations

import base64
import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from adapters.eu_ai_act_annex_iv import (
    ADAPTER_NAME,
    COUNTERPARTY_ROLE,
    PRIMARY_ROLE,
    REPORT_SEAL_SCHEMA,
    build_sample_ai_act_package,
    compute_audit_report_sha256,
    evaluate_ai_act_package,
    seal_ai_act_attestation,
    verify_ai_act_bundle,
    verify_sealed_ai_act_report,
)
from sovereign_core.attest import canonical_json, sha256_hex
from sovereign_core.cosign import cosign_attestation, verify_ledger_chain


class TestTamperEvidentReportSeals(unittest.TestCase):
    def _seal_valid(self, td: Path, *, ledger_path: Path | None = None):
        return seal_ai_act_attestation(
            build_sample_ai_act_package(),
            provider_key_dir=td / "provider",
            assessor_key_dir=td / "assessor",
            ledger_path=ledger_path,
            deterministic_tsq=True,
            generated_at_utc="2026-12-07T06:00:00Z",
        )

    def test_valid_sealed_report_and_bilateral_certificate_verify_cleanly(self):
        with tempfile.TemporaryDirectory() as td:
            res = self._seal_valid(Path(td))
            self.assertTrue(res["ai_act_pass"])
            self.assertEqual(res["exit_code"], 0)
            self.assertIsNotNone(res["certificate"])
            self.assertIsNotNone(res["sealed_report"])
            self.assertEqual(res["sealed_report"]["schema"], REPORT_SEAL_SCHEMA)

            ok_cert, reason_cert = verify_ai_act_bundle(res["certificate"])
            self.assertTrue(ok_cert, reason_cert)
            self.assertEqual(reason_cert, "VERIFIED_BILATERAL_ED25519_RFC3161")

            ok_rep, reason_rep = verify_sealed_ai_act_report(res["sealed_report"])
            self.assertTrue(ok_rep, reason_rep)
            self.assertEqual(reason_rep, "VERIFIED_SEALED_AI_ACT_REPORT")

            # Verify dossier contains key cryptographic bindings
            self.assertIn(res["sealed_report"]["seal"]["seal_sha256"], res["dossier_md"])
            self.assertIn("100.00%", res["dossier_html"])

    def test_tampering_audit_report_detected_even_if_report_and_seal_hashes_recomputed(self):
        with tempfile.TemporaryDirectory() as td:
            res = self._seal_valid(Path(td))
            orig = res["sealed_report"]

            # Attack 1: Direct mutation of a section completeness score
            t1 = copy.deepcopy(orig)
            t1["annex_iv_audit"]["sections"]["1_general_description"]["completeness_pct"] = 99.9
            ok, reason = verify_sealed_ai_act_report(t1)
            self.assertFalse(ok)
            self.assertEqual(reason, "annex_iv_audit_report_sha256_mismatch")

            # Attack 2: Attacker mutates a control sha256 AND recomputes report_sha256 + seal_sha256
            # Must STILL fail because certificate.payload.annex_iv_audit_report_sha256 is dual-signed!
            t2 = copy.deepcopy(orig)
            sec1 = t2["annex_iv_audit"]["sections"]["1_general_description"]
            sec1["title"] = "Tampered Section Title"
            t2["annex_iv_audit"]["report_sha256"] = compute_audit_report_sha256(t2["annex_iv_audit"])
            t2["seal"]["annex_iv_audit_sha256"] = t2["annex_iv_audit"]["report_sha256"]
            seal_body = {k: v for k, v in t2["seal"].items() if k != "seal_sha256"}
            t2["seal"]["seal_sha256"] = sha256_hex(canonical_json(seal_body))
            ok2, reason2 = verify_sealed_ai_act_report(t2)
            self.assertFalse(ok2)
            self.assertEqual(reason2, "annex_iv_audit_payload_binding_mismatch")

            # Attack 3: Mutate section control count inside audit report + recompute report_sha256
            t3 = copy.deepcopy(orig)
            t3["annex_iv_audit"]["sections"]["2_design_and_development"]["controls_verified_cnt"] = 3
            t3["annex_iv_audit"]["report_sha256"] = compute_audit_report_sha256(t3["annex_iv_audit"])
            ok3, reason3 = verify_sealed_ai_act_report(t3)
            self.assertFalse(ok3)
            self.assertIn("control_count_tampered", reason3)

    def test_tampering_eu_doc_annex_v_or_seal_detected(self):
        with tempfile.TemporaryDirectory() as td:
            res = self._seal_valid(Path(td))
            orig = res["sealed_report"]

            # Tamper Annex V DoC signatory identity
            t_doc = copy.deepcopy(orig)
            t_doc["eu_doc_annex_v"]["annex_v_fields"]["signatory_identity"] = "Forged Signatory"
            ok_doc, reason_doc = verify_sealed_ai_act_report(t_doc)
            self.assertFalse(ok_doc)
            self.assertEqual(reason_doc, "eu_doc_annex_v_sha256_mismatch")

            # Tamper report seal digest
            t_seal = copy.deepcopy(orig)
            t_seal["seal"]["seal_sha256"] = sha256_hex(b"forged-seal")
            ok_seal, reason_seal = verify_sealed_ai_act_report(t_seal)
            self.assertFalse(ok_seal)
            self.assertEqual(reason_seal, "report_seal_sha256_mismatch")

            # Inject extra unverified key into seal object -> must reject fail-closed
            t_inject = copy.deepcopy(orig)
            t_inject["seal"]["injected_claim"] = "unverified"
            ok_inj, reason_inj = verify_sealed_ai_act_report(t_inject)
            self.assertFalse(ok_inj)
            self.assertEqual(reason_inj, "report_seal_unexpected_keys")

            # Tamper top-level subject
            t_subj = copy.deepcopy(orig)
            t_subj["subject"] = "aisys:FORGED|ver:9.9.9|cat:FAKE"
            ok_subj, reason_subj = verify_sealed_ai_act_report(t_subj)
            self.assertFalse(ok_subj)
            self.assertEqual(reason_subj, "sealed_report_subject_mismatch")

    def test_tampering_certificate_payload_signatures_and_rfc3161_tsq_detected(self):
        with tempfile.TemporaryDirectory() as td:
            res = self._seal_valid(Path(td))
            orig = res["sealed_report"]

            # 1. Payload field tamper
            t_pay = copy.deepcopy(orig)
            t_pay["certificate"]["payload"]["art15_accuracy_score"] = 0.9999
            ok, reason = verify_sealed_ai_act_report(t_pay)
            self.assertFalse(ok)
            self.assertEqual(reason, "payload_sha256_mismatch")

            # 2. Payload + payload_sha256 recomputed -> caught by RFC 3161 digest mismatch
            t_pay2 = copy.deepcopy(t_pay)
            t_pay2["certificate"]["payload_sha256"] = sha256_hex(canonical_json(t_pay2["certificate"]["payload"]))
            ok2, reason2 = verify_sealed_ai_act_report(t_pay2)
            self.assertFalse(ok2)
            self.assertEqual(reason2, "rfc3161_digest_mismatch")

            # 3. Primary Ed25519 signature bitflip
            t_psig = copy.deepcopy(orig)
            raw_sig = bytearray(base64.b64decode(t_psig["certificate"]["primary"]["signature_b64"]))
            raw_sig[0] ^= 0xFF
            t_psig["certificate"]["primary"]["signature_b64"] = base64.b64encode(bytes(raw_sig)).decode("ascii")
            ok3, reason3 = verify_sealed_ai_act_report(t_psig)
            self.assertFalse(ok3)
            self.assertEqual(reason3, "primary_ed25519_signature_invalid")

            # 4. Counterparty Ed25519 signature bitflip
            t_csig = copy.deepcopy(orig)
            raw_csig = bytearray(base64.b64decode(t_csig["certificate"]["counterparty"]["signature_b64"]))
            raw_csig[-1] ^= 0xFF
            t_csig["certificate"]["counterparty"]["signature_b64"] = base64.b64encode(bytes(raw_csig)).decode("ascii")
            ok4, reason4 = verify_sealed_ai_act_report(t_csig)
            self.assertFalse(ok4)
            self.assertEqual(reason4, "counterparty_ed25519_signature_invalid")

            # 5. RFC 3161 TSQ DER tamper
            t_tsq = copy.deepcopy(orig)
            raw_tsq = bytearray(base64.b64decode(t_tsq["certificate"]["rfc3161_tsa"]["tsq_der_b64"]))
            raw_tsq[-1] ^= 0x01
            t_tsq["certificate"]["rfc3161_tsa"]["tsq_der_b64"] = base64.b64encode(bytes(raw_tsq)).decode("ascii")
            ok5, reason5 = verify_sealed_ai_act_report(t_tsq)
            self.assertFalse(ok5)
            self.assertEqual(reason5, "rfc3161_tsq_sha256_mismatch")

    def test_same_key_self_cosign_role_swap_and_forged_noncompliant_payload_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            p_dir = tp / "provider"
            a_dir = tp / "assessor"

            # 1. Self-cosign with identical key material must raise and never verify
            ev = evaluate_ai_act_package(build_sample_ai_act_package())
            cert_valid = cosign_attestation(
                ADAPTER_NAME,
                ev["subject"],
                ev["payload"],
                primary_role=PRIMARY_ROLE,
                primary_key_dir=p_dir,
                counterparty_role=COUNTERPARTY_ROLE,
                counterparty_key_dir=a_dir,
                deterministic_tsq=True,
            )
            # Copy provider's key into assessor key filename to force same-key collision
            same_dir = tp / "same_key"
            same_dir.mkdir()
            (same_dir / f"{PRIMARY_ROLE}_ed25519.key.pem").write_bytes((p_dir / f"{PRIMARY_ROLE}_ed25519.key.pem").read_bytes())
            (same_dir / f"{PRIMARY_ROLE}_ed25519.pub.pem").write_bytes((p_dir / f"{PRIMARY_ROLE}_ed25519.pub.pem").read_bytes())
            (same_dir / f"{COUNTERPARTY_ROLE}_ed25519.key.pem").write_bytes((p_dir / f"{PRIMARY_ROLE}_ed25519.key.pem").read_bytes())
            (same_dir / f"{COUNTERPARTY_ROLE}_ed25519.pub.pem").write_bytes((p_dir / f"{PRIMARY_ROLE}_ed25519.pub.pem").read_bytes())
            with self.assertRaisesRegex(ValueError, "same_key_self_cosign_forbidden"):
                cosign_attestation(
                    ADAPTER_NAME,
                    ev["subject"],
                    ev["payload"],
                    primary_role=PRIMARY_ROLE,
                    primary_key_dir=same_dir,
                    counterparty_role=COUNTERPARTY_ROLE,
                    counterparty_key_dir=same_dir,
                    deterministic_tsq=True,
                )

            # 2. Role swap rejected
            swapped = cosign_attestation(
                ADAPTER_NAME,
                ev["subject"],
                ev["payload"],
                primary_role=COUNTERPARTY_ROLE,
                primary_key_dir=a_dir,
                counterparty_role=PRIMARY_ROLE,
                counterparty_key_dir=p_dir,
                deterministic_tsq=True,
            )
            ok_swap, reason_swap = verify_ai_act_bundle(swapped)
            self.assertFalse(ok_swap)
            self.assertEqual(reason_swap, "expected_roles_mismatch")

            # 3. Cross-adapter certificate replay rejected
            wrong_adapter = cosign_attestation(
                "other_adapter",
                ev["subject"],
                ev["payload"],
                primary_role=PRIMARY_ROLE,
                primary_key_dir=p_dir,
                counterparty_role=COUNTERPARTY_ROLE,
                counterparty_key_dir=a_dir,
                deterministic_tsq=True,
            )
            ok_ad, reason_ad = verify_ai_act_bundle(wrong_adapter)
            self.assertFalse(ok_ad)
            self.assertEqual(reason_ad, "unexpected_adapter")

            # 4. Validly dual-signed forged certificate carrying non-compliant payload metrics MUST fail closed
            forged_cases = [
                ({"art5_prohibited_hits_cnt": 1}, "art5_prohibited_hits_nonzero"),
                ({"annex_iv_sections_verified_cnt": 8}, "annex_iv_sections_incomplete"),
                ({"annex_iv_completeness_score": 95.0}, "annex_iv_completeness_below_100"),
                ({"annex_iv_gap_cnt": 1}, "annex_iv_gaps_nonzero"),
                ({"art12_log_retention_days": 90}, "art19_retention_insufficient"),
                ({"art12_log_chain_valid": False}, "art12_log_chain_invalid"),
            ]
            for patch, expected_err in forged_cases:
                with self.subTest(patch=patch):
                    forged_payload = {**cert_valid["payload"], **patch}
                    forged_cert = cosign_attestation(
                        ADAPTER_NAME,
                        ev["subject"],
                        forged_payload,
                        primary_role=PRIMARY_ROLE,
                        primary_key_dir=p_dir,
                        counterparty_role=COUNTERPARTY_ROLE,
                        counterparty_key_dir=a_dir,
                        deterministic_tsq=True,
                    )
                    ok_f, reason_f = verify_ai_act_bundle(forged_cert)
                    self.assertFalse(ok_f)
                    self.assertEqual(reason_f, expected_err)

    def test_hash_chained_ledger_tamper_detection(self):
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            ledger = tp / "compliance_ledger.jsonl"

            res1 = self._seal_valid(tp, ledger_path=ledger)
            self.assertIsNotNone(res1["ledger_record"])
            self.assertEqual(res1["ledger_record"]["prev_ledger_hash"], "GENESIS")

            pkg2 = build_sample_ai_act_package()
            pkg2["system_version"] = "3.2.2-eu"
            res2 = seal_ai_act_attestation(
                pkg2,
                provider_key_dir=tp / "provider",
                assessor_key_dir=tp / "assessor",
                ledger_path=ledger,
                deterministic_tsq=True,
            )
            self.assertIsNotNone(res2["ledger_record"])
            self.assertEqual(res2["ledger_record"]["prev_ledger_hash"], res1["ledger_record"]["entry_hash"])

            ok, reason, count = verify_ledger_chain(ledger)
            self.assertTrue(ok, reason)
            self.assertEqual(count, 2)

            # Tamper record 1 on disk -> ledger chain verification must fail closed
            lines = ledger.read_text(encoding="utf-8").splitlines()
            rec1 = json.loads(lines[0])
            rec1["subject"] = "aisys:TAMPERED"
            lines[0] = json.dumps(rec1, sort_keys=True)
            ledger.write_text("\n".join(lines) + "\n", encoding="utf-8")

            ok_t, reason_t, _ = verify_ledger_chain(ledger)
            self.assertFalse(ok_t)
            self.assertEqual(reason_t, "entry_hash_mismatch_line:1")

    def test_cli_end_to_end_seal_verify_and_tamper_rejection(self):
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            report_path = tp / "sealed_report.json"
            dossier_md = tp / "dossier.md"
            dossier_html = tp / "dossier.html"
            ledger_path = tp / "ledger.jsonl"
            key_dir = tp / "keys"

            # 1. CLI seal PASS
            proc_seal = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "adapters.eu_ai_act_annex_iv.ai_act_seal",
                    "--key-dir",
                    str(key_dir),
                    "--ledger",
                    str(ledger_path),
                    "--out-report",
                    str(report_path),
                    "--out-dossier-md",
                    str(dossier_md),
                    "--out-dossier-html",
                    str(dossier_html),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_seal.returncode, 0, proc_seal.stderr)
            out_seal = json.loads(proc_seal.stdout)
            self.assertTrue(out_seal["ai_act_pass"])
            self.assertEqual(out_seal["completeness_score"], 100.0)
            self.assertIsNotNone(out_seal["seal_sha256"])
            self.assertTrue(report_path.is_file())
            self.assertTrue(dossier_md.is_file())
            self.assertTrue(dossier_html.is_file())
            self.assertTrue(ledger_path.is_file())

            # 2. CLI offline verify genuine sealed report -> exit 0
            proc_verify = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "adapters.eu_ai_act_annex_iv.ai_act_seal",
                    "--verify-report",
                    str(report_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_verify.returncode, 0, proc_verify.stderr)
            out_v = json.loads(proc_verify.stdout)
            self.assertTrue(out_v["verified"])
            self.assertEqual(out_v["reason"], "VERIFIED_SEALED_AI_ACT_REPORT")

            # 3. Tamper 1 field in sealed report file -> CLI offline verify MUST fail with exit code 2
            rep_obj = json.loads(report_path.read_text(encoding="utf-8"))
            rep_obj["annex_iv_audit"]["completeness_score"] = 99.0
            report_path.write_text(json.dumps(rep_obj, indent=2), encoding="utf-8")

            proc_tampered = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "adapters.eu_ai_act_annex_iv.ai_act_seal",
                    "--verify-report",
                    str(report_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_tampered.returncode, 2)
            out_t = json.loads(proc_tampered.stdout)
            self.assertFalse(out_t["verified"])
            self.assertEqual(out_t["reason"], "annex_iv_audit_report_sha256_mismatch")

            # 4. CLI --audit-only on missing_evidence_control -> exit 2, partial gap score
            proc_fail = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "adapters.eu_ai_act_annex_iv.ai_act_seal",
                    "--audit-only",
                    "--fail-mode",
                    "missing_evidence_control",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_fail.returncode, 2)
            out_f = json.loads(proc_fail.stdout)
            self.assertFalse(out_f["ai_act_pass"])
            self.assertLess(out_f["completeness_score"], 100.0)
            self.assertGreater(out_f["gap_score"], 0.0)

    def test_cli_verify_bundle_and_input_with_evidence_root(self):
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            ev_dir = tp / "evidence_files"
            ev_dir.mkdir()
            doc_file = ev_dir / "sec9_pmm_plan.md"
            doc_bytes = b"# Article 72 Post-Market Monitoring Plan v3.2.1\nQuarterly drift & incident review.\n"
            doc_file.write_bytes(doc_bytes)

            pkg = build_sample_ai_act_package()
            pmm_ctrl = pkg["annex_iv_sections"]["9_post_market_monitoring_art72"]["evidence"]["post_market_monitoring_plan_art72"]
            pmm_ctrl["artifact_path"] = "sec9_pmm_plan.md"
            pmm_ctrl["sha256"] = sha256_hex(doc_bytes)

            pkg_path = tp / "package.json"
            pkg_path.write_text(json.dumps(pkg, indent=2), encoding="utf-8")
            report_path = tp / "report.json"

            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "adapters.eu_ai_act_annex_iv.ai_act_seal",
                    "--input",
                    str(pkg_path),
                    "--evidence-root",
                    str(ev_dir),
                    "--key-dir",
                    str(tp / "keys"),
                    "--out-report",
                    str(report_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            sealed = json.loads(report_path.read_text(encoding="utf-8"))

            cert_path = tp / "cert.json"
            cert_path.write_text(json.dumps(sealed["certificate"], indent=2), encoding="utf-8")
            proc_b = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "adapters.eu_ai_act_annex_iv.ai_act_seal",
                    "--verify-bundle",
                    str(cert_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_b.returncode, 0, proc_b.stderr)
            out_b = json.loads(proc_b.stdout)
            self.assertTrue(out_b["verified"])
            self.assertEqual(out_b["reason"], "VERIFIED_BILATERAL_ED25519_RFC3161")


if __name__ == "__main__":
    unittest.main()
