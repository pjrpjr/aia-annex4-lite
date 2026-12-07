import tempfile
import unittest
from pathlib import Path

from adapters.eu_ai_act_annex_iv import (
    build_sample_ai_act_package,
    seal_ai_act_attestation,
    verify_ai_act_bundle,
    verify_sealed_ai_act_report,
)


class TestAIAStandalone(unittest.TestCase):
    def test_pass_and_art5_block(self):
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            ok_res = seal_ai_act_attestation(
                build_sample_ai_act_package(),
                provider_key_dir=tp / "p",
                assessor_key_dir=tp / "a",
                deterministic_tsq=True,
            )
            self.assertTrue(ok_res["ai_act_pass"])
            self.assertEqual(ok_res["evaluation"]["completeness_score"], 100.0)
            self.assertEqual(ok_res["evaluation"]["gap_score"], 0.0)
            v_ok, reason = verify_ai_act_bundle(ok_res["certificate"])
            self.assertTrue(v_ok, reason)
            s_ok, s_reason = verify_sealed_ai_act_report(ok_res["sealed_report"])
            self.assertTrue(s_ok, s_reason)

            bad = seal_ai_act_attestation(
                build_sample_ai_act_package(fail_mode="art5_prohibited"),
                provider_key_dir=tp / "p",
                assessor_key_dir=tp / "a",
                deterministic_tsq=True,
            )
            self.assertFalse(bad["ai_act_pass"])
            self.assertIsNone(bad["certificate"])
            self.assertIsNone(bad["sealed_report"])

    def test_missing_evidence_fails_closed_with_gap_score(self):
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            res = seal_ai_act_attestation(
                build_sample_ai_act_package(fail_mode="missing_evidence_control"),
                provider_key_dir=tp / "p",
                assessor_key_dir=tp / "a",
                deterministic_tsq=True,
            )
            self.assertFalse(res["ai_act_pass"])
            self.assertEqual(res["exit_code"], 2)
            self.assertIsNone(res["certificate"])
            self.assertIsNone(res["sealed_report"])
            self.assertLess(res["evaluation"]["completeness_score"], 100.0)
            self.assertGreater(res["evaluation"]["gap_score"], 0.0)


if __name__ == "__main__":
    unittest.main()
