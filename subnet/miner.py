import hashlib
from typing import Dict, List
from subnet.protocol import ProofAuditSynapse


class KalnischMiner:
    \"\"\"
    Mineur Kalnisch v1 : analyse un payload d'audit (NFC, document, média)
    et retourne un score d'intégrité, un flag d'altération et les anomalies.
    \"\"\"

    def __init__(self, miner_id: str = "miner-01"):
        self.miner_id = miner_id

    def analyze(self, synapse: ProofAuditSynapse) -> ProofAuditSynapse:
        anomalies: List[str] = []
        score = 100

        # 1. Vérification du hash minimal
        if not synapse.payload_hash or len(synapse.payload_hash) < 16:
            anomalies.append("invalid_payload_hash")
            score -= 40

        # 2. Vérification anti-clone du compteur NFC (si présent)
        if synapse.metadata.nfc_counter is not None:
            prev_counters = [
                h.get("nfc_counter", -1)
                for h in synapse.history_context
                if h.get("nfc_counter") is not None
            ]
            if prev_counters and synapse.metadata.nfc_counter <= max(prev_counters):
                anomalies.append("nfc_counter_rollback")
                score -= 50

        # 3. Vérification de cohérence chronologique
        prev_ts = [
            h.get("timestamp", 0)
            for h in synapse.history_context
            if h.get("timestamp") is not None
        ]
        if prev_ts and synapse.metadata.timestamp < max(prev_ts):
            anomalies.append("chrono_rollback")
            score -= 45

        # 4. Vérification basique de texte / mots-clés suspects (ex: retouche / incohérence)
        if synapse.extracted_text_raw:
            lowered = synapse.extracted_text_raw.lower()
            if any(flag in lowered for flag in ["edited", "photoshop", "tampered", "invalid_vin"]):
                anomalies.append("metadata_or_text_tampering")
                score -= 55

        final_score = max(0, min(100, score))
        is_tampered = final_score < 60 or len(anomalies) > 0

        synapse.integrity_score = final_score
        synapse.is_tampered = is_tampered
        synapse.detected_anomalies = anomalies
        synapse.evidence_justification = (
            f"Audit completed by {self.miner_id}: {len(anomalies)} anomaly(ies) detected."
        )
        synapse.miner_signature = hashlib.sha256(
            f"{self.miner_id}:{synapse.payload_hash}:{final_score}".encode("utf-8")
        ).hexdigest()[:16]

        return synapse
