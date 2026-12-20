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
| 3 | Non | 0.658 (0.3730) | 0.658 (0.3730) | 0.6247 (0.2540) |
| 4 | Oui | 0.7332 (0.4290) | 0.7332 (0.4290) | 0.0 (0.1419) |
| 5 | Non | 0.658 (0.3831) | 0.658 (0.3831) | 0.6247 (0.2339) |
| 6 | Oui | 0.7332 (0.4347) | 0.7332 (0.4347) | 0.0 (0.1307) |

Consensus médian désormais pondéré par `honeypot_trust` dans `subnet/validator.py` ; prochaine étape : branchement testnet Bittensor et tests multi-mineurs.
