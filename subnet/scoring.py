from typing import Dict

def compute_miner_score(
    miner_verdict: Dict,
    ground_truth: Dict,
    is_honeypot: bool,
    response_time: float,
    max_allowed_time: float = 4.0
) -> float:
    if response_time > max_allowed_time or miner_verdict is None:
        return 0.0

    score = 0.0

    if is_honeypot:
        expected_tampered = ground_truth["is_tampered"]
        miner_tampered = miner_verdict.get("is_tampered", False)

        if miner_tampered == expected_tampered:
            score += 0.60
            error = abs(miner_verdict.get("integrity_score", 50) - ground_truth["expected_score"])
            score += max(0.0, 1.0 - (error / 100.0)) * 0.20
        else:
            return 0.0
    else:
        median_consensus_score = ground_truth["median_consensus_score"]
        error = abs(miner_verdict.get("integrity_score", 50) - median_consensus_score)
        score += max(0.0, 1.0 - (error / 25.0)) * 0.70

    latency_multiplier = max(0.5, 1.0 - (response_time / max_allowed_time) * 0.2)
    return round(score * latency_multiplier, 4)
