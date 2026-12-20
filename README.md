# Kalnisch

*Decentralized Proof-Audit & Honeypot Subnet on Bittensor*

Audit d'intégrité multi-sources (NFC, documents, médias), détection de falsification et mécanisme d'incitation par honeypots sur Bittensor.

![Architecture Kalnisch](docs/assets/architecture.png)

## Simulation locale (Honeypot & EMA)

> Simulation hors-chaîne exécutée sous WSL2 (Python 3.12, pydantic, numpy) pour valider le mécanisme d'incitation avant branchement testnet Bittensor.

Commande : python -m benchmarks.simulate_round

| Round | Honeypot | miner-01 (poids) | miner-02 (poids) | miner-cheat (poids) |
| :--- | :--- | :--- | :--- | :--- |
| 1 | Non | 0.658 (0.3363) | 0.658 (0.3363) | 0.6247 (0.3275) |
| 2 | Oui | 0.7332 (0.4085) | 0.7332 (0.4085) | 0.0 (0.1830) |
| 3 | Oui | 0.7332 (0.4489) | 0.7332 (0.4489) | 0.0 (0.1023) |
| 4 | Oui | 0.7332 (0.4714) | 0.7332 (0.4714) | 0.0 (0.0572) |
| 5 | Non | 0.658 (0.4038) | 0.658 (0.4038) | 0.6247 (0.1925) |
| 6 | Oui | 0.7332 (0.4462) | 0.7332 (0.4462) | 0.0 (0.1076) |

Consensus médian désormais pondéré par `honeypot_trust` dans `subnet/validator.py` ; prochaine étape : branchement testnet Bittensor et tests multi-mineurs.
