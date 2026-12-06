import tempfile, unittest
from pathlib import Path
from adapters.eu_ai_act_annex_iv import build_sample_ai_act_package, seal_ai_act_attestation, verify_ai_act_bundle

class TestAIAStandalone(unittest.TestCase):
    def test_pass_and_art5_block(self):
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            ok_res = seal_ai_act_attestation(build_sample_ai_act_package(), provider_key_dir=tp/"p", assessor_key_dir=tp/"a", deterministic_tsq=True)
            self.assertTrue(ok_res["ai_act_pass"])
            v_ok, reason = verify_ai_act_bundle(ok_res["certificate"])
            self.assertTrue(v_ok, reason)
            bad = seal_ai_act_attestation(build_sample_ai_act_package(fail_mode="art5_prohibited"), provider_key_dir=tp/"p", assessor_key_dir=tp/"a", deterministic_tsq=True)
            self.assertFalse(bad["ai_act_pass"])
            self.assertIsNone(bad["certificate"])

if __name__ == "__main__":
    unittest.main()
