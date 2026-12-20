import hashlib
import json
from subnet.miner import KalnischMiner
from subnet.protocol import ProofAuditSynapse, ProofMetadata


def _sha256(data: dict) -> str:
    raw = json.dumps(data, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def run_demo() -> None:
    miner = KalnischMiner(miner_id="miner-demo")

    valid_payload = {"tag_uid": "04A1B2C3D4E5F6", "nfc_counter": 42, "cmac_valid": True}
    spoofed_payload = {"tag_uid": "04A1B2C3D4E5F6", "nfc_counter": 42, "cmac_valid": False, "flag": "tampered"}

    cases = [
        (
            "VALID",
            ProofAuditSynapse(
                metadata=ProofMetadata(
                    timestamp=1760000100,
                    asset_id="ASSET-001",
                    source_type="nfc_check",
                    nfc_tag_uid="04A1B2C3D4E5F6",
                    nfc_counter=42,
                ),
                payload_hash=_sha256(valid_payload),
                extracted_text_raw=json.dumps(valid_payload),
                history_context=[{"timestamp": 1760000000, "nfc_counter": 41}],
            ),
        ),
        (
            "SPOOFED",
            ProofAuditSynapse(
                metadata=ProofMetadata(
                    timestamp=1760000050,
                    asset_id="ASSET-001",
                    source_type="nfc_check",
                    nfc_tag_uid="04A1B2C3D4E5F6",
                    nfc_counter=42,
                ),
                payload_hash=_sha256(spoofed_payload),
                extracted_text_raw="replay_detected / tampered cmac payload",
                history_context=[{"timestamp": 1760000100, "nfc_counter": 42}],
            ),
        ),
    ]

    for label, synapse in cases:
        res = miner.analyze(synapse)
        summary = {
            "integrity_score": res.integrity_score,
            "is_tampered": res.is_tampered,
            "detected_anomalies": res.detected_anomalies,
            "evidence_justification": res.evidence_justification,
            "miner_signature": res.miner_signature,
        }
        print(f"[{label}] {json.dumps(summary, ensure_ascii=False)}")


if __name__ == "__main__":
    run_demo()
