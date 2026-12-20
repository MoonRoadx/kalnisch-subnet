import hashlib
import json
from subnet.miner import KalnischMiner
from subnet.protocol import ProofAuditSynapse, ProofMetadata


def _sha256(data: dict) -> str:
    raw = json.dumps(data, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _build_metadata(source_type: str, asset_id: str, counter: int, cmac_valid: bool) -> ProofMetadata:
    fields = getattr(ProofMetadata, "model_fields", {})
    kwargs = {}
    for name in fields:
        if name in ("source_type", "source", "proof_type"):
            kwargs[name] = source_type
        elif name in ("asset_id", "tag_uid", "entity_id", "serial"):
            kwargs[name] = asset_id
        elif name in ("counter", "nfc_counter", "seq"):
            kwargs[name] = counter
        elif name in ("cmac_valid", "signature_valid", "is_signed"):
            kwargs[name] = cmac_valid
    try:
        return ProofMetadata(**kwargs)
    except Exception:
        return ProofMetadata.model_construct(**kwargs)


def run_demo() -> None:
    miner = KalnischMiner(miner_id="miner-demo")

    valid_payload = {"tag_uid": "04A1B2C3D4E5F6", "counter": 42, "cmac_valid": True, "replay": False}
    spoofed_payload = {"tag_uid": "04A1B2C3D4E5F6", "counter": 42, "cmac_valid": False, "replay": True}

    cases = [
        (
            "VALID",
            ProofAuditSynapse(
                metadata=_build_metadata("nfc", "04A1B2C3D4E5F6", 42, True),
                payload_hash=_sha256(valid_payload),
                extracted_text_raw=json.dumps(valid_payload),
                history_context=[{"counter": 41, "payload_hash": _sha256({"counter": 41})}],
            ),
        ),
        (
            "SPOOFED",
            ProofAuditSynapse(
                metadata=_build_metadata("nfc", "04A1B2C3D4E5F6", 42, False),
                payload_hash="0" * 64,
                extracted_text_raw=json.dumps(spoofed_payload),
                history_context=[{"counter": 42, "payload_hash": _sha256(valid_payload)}],
            ),
        ),
    ]

    for label, synapse in cases:
        res = miner.analyze(synapse) or synapse
        summary = {
            "integrity_score": getattr(res, "integrity_score", None),
            "is_tampered": getattr(res, "is_tampered", None),
            "detected_anomalies": getattr(res, "detected_anomalies", None),
            "evidence_justification": getattr(res, "evidence_justification", None),
        }
        print(f"[{label}] {json.dumps(summary, ensure_ascii=False)}")


if __name__ == "__main__":
    run_demo()
