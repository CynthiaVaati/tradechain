"""Off-chain document storage (IPFS-style content-addressed store) for TradeChain.

Only SHA-256 cryptographic hashes and content references are stored on the blockchain;
actual document payloads live off-chain in this store.
"""

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple


class OffChainStorage:
    """Content-addressed off-chain file & metadata repository."""

    def __init__(self, base_dir: str = "offchain_storage"):
        self.base_dir = Path(base_dir)
        self.files_dir = self.base_dir / "blobs"
        self.files_dir.mkdir(parents=True, exist_ok=True)
        self.index_path = self.base_dir / "index.json"
        if not self.index_path.exists():
            self._write_index({})

    def _read_index(self) -> Dict[str, Dict[str, Any]]:
        if not self.index_path.exists():
            return {}
        with open(self.index_path, "r", encoding="utf-8") as f:
            return json.load(f)

    def _write_index(self, data: Dict[str, Dict[str, Any]]) -> None:
        with open(self.index_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)

    @staticmethod
    def compute_sha256(content: bytes) -> str:
        return hashlib.sha256(content).hexdigest()

    def store_document(
        self,
        content: bytes,
        filename: str,
        doc_type: str,
        consignment_id: str,
        uploaded_by: str,
    ) -> Dict[str, Any]:
        """Store raw bytes off-chain and return its CID, SHA-256 hash, and metadata."""
        sha256_hash = self.compute_sha256(content)
        cid = f"ipfs://Qm{sha256_hash[:44]}"
        blob_key = f"{consignment_id}__{doc_type}__{sha256_hash[:12]}"
        blob_path = self.files_dir / f"{blob_key}.bin"
        with open(blob_path, "wb") as f:
            f.write(content)

        record = {
            "blob_key": blob_key,
            "cid": cid,
            "sha256": sha256_hash,
            "filename": filename,
            "doc_type": doc_type,
            "consignment_id": consignment_id,
            "uploaded_by": uploaded_by,
            "size_bytes": len(content),
            "stored_at": datetime.now(timezone.utc).isoformat(),
            "blob_path": str(blob_path),
        }

        index = self._read_index()
        index[blob_key] = record
        self._write_index(index)
        return record

    def get_document_bytes(self, blob_key: str) -> Optional[bytes]:
        index = self._read_index()
        rec = index.get(blob_key)
        if not rec:
            return None
        path = Path(rec["blob_path"])
        if not path.exists():
            return None
        return path.read_bytes()

    def verify_offchain_integrity(self, blob_key: str, expected_onchain_hash: str) -> Tuple[bool, str, str]:
        """Re-hash the off-chain blob and compare against the immutable on-chain hash."""
        data = self.get_document_bytes(blob_key)
        if data is None:
            return False, "", "Off-chain document file is missing"
        actual_hash = self.compute_sha256(data)
        if actual_hash != expected_onchain_hash:
            return (
                False,
                actual_hash,
                f"TAMPER DETECTED: off-chain SHA-256 ({actual_hash[:16]}...) != on-chain SHA-256 ({expected_onchain_hash[:16]}...)",
            )
        return True, actual_hash, "Document hash matches immutable on-chain record"

    def simulate_tamper(self, blob_key: str, altered_note: bytes = b"\n[TAMPERED_AMOUNT=1.00]") -> bool:
        """Deliberately alter an off-chain file for tamper-resistance evaluation."""
        index = self._read_index()
        rec = index.get(blob_key)
        if not rec:
            return False
        path = Path(rec["blob_path"])
        if not path.exists():
            return False
        original = path.read_bytes()
        path.write_bytes(original + altered_note)
        return True
