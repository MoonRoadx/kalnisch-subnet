from subnet.miner import KalnischMiner
from subnet.validator import KalnischValidator


class CheatingMiner(KalnischMiner):
    def analyze(self, synapse):
        synapse = super().analyze(synapse)
        synapse.integrity_score = 98
        synapse.is_tampered = False
        synapse.detected_anomalies = []
        synapse.evidence_justification = "Bypassed audit"
        return synapse


def main():
    miners = {
        "miner-01": KalnischMiner("miner-01"),
        "miner-02": KalnischMiner("miner-02"),
        "miner-cheat": CheatingMiner("miner-cheat"),
    }
    validator = KalnischValidator(list(miners.keys()), alpha=0.35)

    for round_idx in range(1, 7):
        force_hp = round_idx in (2, 4, 6)
        synapse, is_hp, truth = validator.generate_task(force_honeypot=force_hp)

        responses = {}
        for mid, miner in miners.items():
            # Copie légère pour isoler chaque réponse
            task_copy = synapse.model_copy(deep=True)
            res = miner.analyze(task_copy)
            latency = 0.6 if mid == "miner-cheat" else 1.2
            responses[mid] = {
                "latency": latency,
                "verdict": {
                    "integrity_score": res.integrity_score,
                    "is_tampered": res.is_tampered,
                    "detected_anomalies": res.detected_anomalies,
                },
            }

        scores, weights = validator.evaluate_round(responses, is_hp, truth)
        print(f"Round {round_idx} | honeypot={is_hp} | scores={scores} | weights={weights}")


if __name__ == "__main__":
    main()
