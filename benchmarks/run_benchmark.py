from subnet.scoring import compute_miner_score

def main():
    honeypot_truth = {"is_tampered": True, "expected_score": 15}
    honest_miner = {"is_tampered": True, "integrity_score": 18}
    cheater_miner = {"is_tampered": False, "integrity_score": 95}

    s_honest = compute_miner_score(honest_miner, honeypot_truth, is_honeypot=True, response_time=1.1)
    s_cheater = compute_miner_score(cheater_miner, honeypot_truth, is_honeypot=True, response_time=0.4)

    print(f"Honest miner honeypot score:  {s_honest}")
    print(f"Cheater miner honeypot score: {s_cheater}")
    assert s_honest > s_cheater

if __name__ == "__main__":
    main()
