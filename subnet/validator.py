import time
import random
import statistics
from typing import List, Dict
from subnet.protocol import ProofAuditSynapse, ProofMetadata
from subnet.scoring import compute_miner_score


def _weighted_median(values: List[float], weights: List[float]) -> float:
    if not values:
        return 50.0
    if not weights or sum(weights) <= 0:
        return float(statistics.median(values))

    paired = sorted(zip(values, weights), key=lambda x: x[0])
    total_w = sum(max(0.0, w) for _, w in paired)
    if total_w <= 0:
        return float(statistics.median(values))

    cumulative = 0.0
    threshold = total_w / 2.0
    for val, w in paired:
        cumulative += max(0.0, w)
        if cumulative >= threshold:
            return float(val)
    return float(paired[-1][0])


class KalnischValidator:
    """
    Validateur Kalnisch v1.1 : génère des tâches réelles et des honeypots synthétiques,
    pondère le consensus médian par l'historique honeypot et met à jour les poids (EMA).
    """

    def __init__(self, miner_ids: List[str], alpha: float = 0.2, trust_alpha: float = 0.5):
        self.miner_ids = miner_ids
        self.alpha = alpha
        self.trust_alpha = trust_alpha
        self.weights: Dict[str, float] = {m: 1.0 / len(miner_ids) for m in miner_ids}
        self.honeypot_trust: Dict[str, float] = {m: 1.0 for m in miner_ids}

    def generate_task(self, force_honeypot: bool = False):
        is_honeypot = force_honeypot or (random.random() < 0.35)
        now = int(time.time())

        if is_honeypot:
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
            trust_list = [self.honeypot_trust.get(mid, 1.0) for mid in responses.keys()]
            ground_truth["median_consensus_score"] = _weighted_median(scores_list, trust_list)

        round_scores: Dict[str, float] = {}
        for mid, payload in responses.items():
            verdict = payload["verdict"]
            s = compute_miner_score(
                miner_verdict=verdict,
                ground_truth=ground_truth,
                is_honeypot=is_honeypot,
                response_time=payload["latency"],
            )
            round_scores[mid] = s

            if is_honeypot:
                passed = (s > 0.0) and bool(verdict.get("is_tampered", False))
                target_trust = 1.0 if passed else 0.05
                prev_trust = self.honeypot_trust.get(mid, 1.0)
                self.honeypot_trust[mid] = (1 - self.trust_alpha) * prev_trust + self.trust_alpha * target_trust

            self.weights[mid] = (1 - self.alpha) * self.weights[mid] + self.alpha * s

        total = sum(self.weights.values()) or 1.0
        self.weights = {k: round(v / total, 4) for k, v in self.weights.items()}
        return round_scores, self.weights
