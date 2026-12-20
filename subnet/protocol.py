from typing import List, Dict, Optional
from pydantic import BaseModel, Field

try:
    import bittensor as bt
    BaseSynapse = getattr(bt, "Synapse", BaseModel)
except (ImportError, AttributeError):
    BaseSynapse = BaseModel


class ProofMetadata(BaseModel):
    timestamp: int = Field(..., description="Timestamp Unix de la preuve / scan")
    asset_id: str = Field(..., description="ID unique de l'actif (ex: VIN, UUID œuvre)")
    nfc_tag_uid: Optional[str] = Field(None, description="UID cryptographique de la puce NFC")
    nfc_counter: Optional[int] = Field(None, description="Compteur de scans de la puce (anti-clone)")
    source_type: str = Field(..., description="Type de preuve: 'nfc_check' | 'document' | 'media'")


class ProofAuditSynapse(BaseSynapse):
    metadata: ProofMetadata = Field(..., description="Métadonnées d'ancrage de la preuve")
    payload_hash: str = Field(..., description="Hash cryptographique de la preuve (SHA-256)")
    extracted_text_raw: Optional[str] = Field(None, description="Données OCR ou texte brut si disponible")
    media_url_or_hash: Optional[str] = Field(None, description="Hash ou URI de la pièce jointe (facture, photo)")
    history_context: List[Dict] = Field(default_factory=list, description="Historique antérieur de l'actif")

    integrity_score: Optional[int] = Field(None, description="Score d'intégrité (0-100)")
    is_tampered: Optional[bool] = Field(None, description="Flag d'altération détectée")
    detected_anomalies: List[str] = Field(default_factory=list, description="Anomalies relevées")
    evidence_justification: Optional[str] = Field(None, description="Justification de l'évaluation")
    miner_signature: Optional[str] = Field(None, description="Signature du mineur")
