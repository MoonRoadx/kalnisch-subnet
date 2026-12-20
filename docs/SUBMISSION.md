# Kalnisch Subnet - Dossier de soumission (HackQuest / Bitstarter)

## 1. Pitch (30s)
**Kalnisch** est un sous-réseau décentralisé d'audit d'intégrité multi-sources (NFC, documents, médias) conçu pour détecter les replays, rollbacks de compteur et altérations de métadonnées. Pour neutraliser les mineurs tricheurs ou collusoires, le validateur combine des **honeypots synthétiques**, une **médiane pondérée par l'historique de confiance (`honeypot_trust`)** et un lissage **EMA**.

## 2. Problème & Solution
- **Problème** : les preuves d'intégrité (scans NFC, dossiers techniques, médias) sont vulnérables aux rejeux, retours arrière d'horodatage et manipulations de métadonnées ; un consensus naïf reste sensible aux mineurs malhonnêtes.
- **Solution** :
  - Protocole typé (`subnet/protocol.py`) avec repli Pydantic compatible **Bittensor v11** (`11.3.15`).
  - Mineur déterministe/extensible (`subnet/miner.py`) détectant `nfc_counter_rollback`, `chrono_rollback`, `metadata_or_text_tampering` et `invalid_payload_hash`.
  - Validateur (`subnet/validator.py`) mettant à jour `honeypot_trust` sur les pièges, pondérant la médiane des rounds normaux et lissant les poids en EMA.

## 3. Preuves reproductibles (WSL2 / Ubuntu)
```bash
source .venv/bin/activate
python -m unittest discover -s tests -v
python -m benchmarks.simulate_round
python -m connectors.nfc_demo
```

- **Tests unitaires** : `2/2 OK` (`test_miner_valid_and_spoofed_nfc`, `test_validator_honeypot_trust_and_weighted_median`).
- **Simulation locale** : sur 6 rounds (dont 4 honeypots), `miner-01` et `miner-02` montent à `0.4778` chacun tandis que `miner-cheat` descend à `0.0443`.
- **Démo NFC** : `[VALID]` -> score `100`, `is_tampered: false` ; `[SPOOFED]` -> score `0`, `is_tampered: true`, 3 anomalies détectées.

## 4. État Testnet Bittensor
- Environnement validé sous WSL2 (`.venv`, `bittensor==11.3.15`, `btcli`).
- Wallet dédié testnet créé (`kalnisch_test` / hotkey `miner_01`), hors dépôt Git.
- Connexion `Subtensor(network="test")` vérifiée (bloc `8705045`). Enregistrement d'UID et déploiement multi-mineurs prévus en phase suivante.

## 5. Script vidéo (60-90s)
1. **0-15s** : dépôt `MoonRoadx/kalnisch-subnet` et architecture (`protocol.py`, `miner.py`, `validator.py`, `connectors/nfc_demo.py`).
2. **15-35s** : `unittest` + `simulate_round` (chute du poids de `miner-cheat`).
3. **35-55s** : `nfc_demo` (`[VALID]` vs `[SPOOFED]`).
4. **55-75s** : pondération `honeypot_trust` + compatibilité Bittensor v11.
5. **75-90s** : connexion testnet (`block 8705045`) et feuille de route multi-mineurs.
