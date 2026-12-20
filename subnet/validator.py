import time
import random
import statistics
from typing import List, Dict
from subnet.protocol import ProofAuditSynapse, ProofMetadata
from subnet.scoring import compute_miner_score


class KalnischValidator:
    \"\"\"
    Validateur Kalnisch v1 : génère des tâches réelles et des honeypots synthétiques,
    interroge les mineurs et met à jour les poids (EMA) pour le consensus.
    \"\"\"

    def __init__(self, miner_ids: List[str], alpha: float = 0.2):
        self.miner_ids = miner_ids
        self.alpha = alpha
        self.weights: Dict[str, float] = {m: 1.0 / len(miner_ids) for m in miner_ids}

    def generate_task(self, force_honeypot: bool = False):
        is_honeypot = force_honeypot or (random.random() < 0.35)
        now = int(time.time())

        if is_honeypot:
            # Injection d'un faux dossier (ex: rollback NFC + timestamp inversé)
            synapse = ProofAuditSynapse(
                metadata=ProofMetadata(
                    timestamp=now - 5000,
                    asset_id="ASSET-HP-001",
                    nfc_tag_uid="04A1B2C3D4",
                    nfc_counter=12,
                    source_type="nfc_check",
                ),
                payload_hash="hp_tampered_hash_987654321",
                extracted_text_raw="Invoice_2026_edited_metadata",
                history_context=[{"timestamp": now - 100, "nfc_counter": 15}],
            )
            ground_truth = {"is_tampered": True, "expected_score": 10}
        else:
            synapse = ProofAuditSynapse(
                metadata=ProofMetadata(
                    timestamp=now,
                    asset_id="ASSET-REAL-042",
                    nfc_tag_uid="04F9E8D7C6",
                    nfc_counter=22,
                    source_type="nfc_check",
                ),
                payload_hash="valid_sha256_hash_abcdef123456",
                extracted_text_raw="Maintenance verified - oil change & filter",
                history_context=[{"timestamp": now - 86400, "nfc_counter": 21}],
            )
            ground_truth = {"is_tampered": False, "expected_score": 100}

        return synapse, is_honeypot, ground_truth

    def evaluate_round(self, responses: Dict[str, Dict], is_honeypot: bool, ground_truth: Dict):
        if not is_honeypot:
            scores_list = [r["verdict"].get("integrity_score", 50) for r in responses.values()]
            ground_truth["median_consensus_score"] = statistics.median(scores_list)

        round_scores: Dict[str, float] = {}
        for mid, payload in responses.items():
            s = compute_miner_score(
                miner_verdict=payload["verdict"],
                ground_truth=ground_truth,
                is_honeypot=is_honeypot,
                response_time=payload["latency"],
            )
            round_scores[mid] = s
            # Mise à jour EMA des poids
            self.weights[mid] = (1 - self.alpha) * self.weights[mid] + self.alpha * s

        # Normalisation
        total = sum(self.weights.values()) or 1.0
        self.weights = {k: round(v / total, 4) for k, v in self.weights.items()}
        return round_scores, self.weights
