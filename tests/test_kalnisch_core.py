import unittest
from subnet.miner import KalnischMiner
from subnet.protocol import ProofAuditSynapse, ProofMetadata
from subnet.validator import KalnischValidator


class TestKalnischCore(unittest.TestCase):
    def test_miner_valid_and_spoofed_nfc(self) -> None:
        miner = KalnischMiner(miner_id="miner-test")

        valid = ProofAuditSynapse(
            metadata=ProofMetadata(
                timestamp=1760000100,
                asset_id="ASSET-001",
                source_type="nfc_check",
                nfc_tag_uid="04A1B2C3D4E5F6",
                nfc_counter=42,
            ),
            payload_hash="a" * 64,
            extracted_text_raw='{"nfc_counter":42,"cmac_valid":true}',
            history_context=[{"timestamp": 1760000000, "nfc_counter": 41}],
        )
        res_valid = miner.analyze(valid)
        self.assertEqual(res_valid.integrity_score, 100)
        self.assertFalse(res_valid.is_tampered)
        self.assertEqual(res_valid.detected_anomalies, [])

        spoofed = ProofAuditSynapse(
            metadata=ProofMetadata(
                timestamp=1760000050,
                asset_id="ASSET-001",
                source_type="nfc_check",
                nfc_tag_uid="04A1B2C3D4E5F6",
                nfc_counter=42,
            ),
            payload_hash="0" * 64,
            extracted_text_raw="replay_detected / tampered cmac payload",
            history_context=[{"timestamp": 1760000100, "nfc_counter": 42}],
        )
        res_spoofed = miner.analyze(spoofed)
        self.assertEqual(res_spoofed.integrity_score, 0)
        self.assertTrue(res_spoofed.is_tampered)
        self.assertIn("nfc_counter_rollback", res_spoofed.detected_anomalies)
        self.assertIn("chrono_rollback", res_spoofed.detected_anomalies)
        self.assertIn("metadata_or_text_tampering", res_spoofed.detected_anomalies)

    def test_validator_honeypot_trust_and_weighted_median(self) -> None:
        validator = KalnischValidator(miner_ids=["m-good", "m-cheat"], alpha=0.2, trust_alpha=0.5)

        hp_responses = {
            "m-good": {"verdict": {"integrity_score": 10, "is_tampered": True}, "latency": 0.8},
            "m-cheat": {"verdict": {"integrity_score": 95, "is_tampered": False}, "latency": 0.4},
        }
        _, weights_after_hp = validator.evaluate_round(
            hp_responses, is_honeypot=True, ground_truth={"is_tampered": True, "expected_score": 10}
        )
        self.assertLess(validator.honeypot_trust["m-cheat"], validator.honeypot_trust["m-good"])
        self.assertGreater(weights_after_hp["m-good"], weights_after_hp["m-cheat"])

        gt_normal = {"is_tampered": False, "expected_score": 100}
        normal_responses = {
            "m-good": {"verdict": {"integrity_score": 95, "is_tampered": False}, "latency": 0.8},
            "m-cheat": {"verdict": {"integrity_score": 10, "is_tampered": True}, "latency": 0.4},
        }
        validator.evaluate_round(normal_responses, is_honeypot=False, ground_truth=gt_normal)
        self.assertEqual(gt_normal["median_consensus_score"], 95.0)


if __name__ == "__main__":
    unittest.main()
