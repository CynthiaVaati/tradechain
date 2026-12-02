"""Permissioned Blockchain Ledger for TradeChain.

Models a Hyperledger Fabric-style consortium channel ('tradechannel') where
registered MSP actors submit endorsed transactions committed into cryptographically
linked blocks with SHA-256 block hashes, Merkle roots, and actor signatures.
"""

import hashlib
import hmac
import json
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


class PermissionedLedger:
    """Append-only permissioned blockchain persisted in SQLite."""

    CHANNEL_NAME = "tradechannel"
    # Deterministic consortium secret key per org for HMAC endorsement proof in simulation
    _ORG_KEYS = {
        "ImporterMSP": b"tradechain-importer-msp-key-2026",
        "ClearingAgentMSP": b"tradechain-agent-msp-key-2026",
        "ShippingLineMSP": b"tradechain-shipping-msp-key-2026",
        "PortAuthorityMSP": b"tradechain-port-msp-key-2026",
        "CustomsMSP": b"tradechain-customs-msp-key-2026",
        "BankMSP": b"tradechain-bank-msp-key-2026",
        "RegulatorMSP": b"tradechain-regulator-msp-key-2026",
        "OrdererMSP": b"tradechain-orderer-msp-key-2026",
    }

    def __init__(self, db_path: str = "data/tradechain.db"):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_db()
        self._ensure_genesis_block()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS blocks (
                    block_index INTEGER PRIMARY KEY,
                    channel TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    merkle_root TEXT NOT NULL,
                    transactions_json TEXT NOT NULL,
                    endorsements_json TEXT NOT NULL,
                    block_hash TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS world_state (
                    consignment_id TEXT PRIMARY KEY,
                    state_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_events (
                    event_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    actor_role TEXT NOT NULL,
                    action TEXT NOT NULL,
                    consignment_id TEXT,
                    status TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    tx_id TEXT
                );

                CREATE TABLE IF NOT EXISTS document_hashes (
                    sha256 TEXT PRIMARY KEY,
                    consignment_id TEXT NOT NULL,
                    doc_type TEXT NOT NULL,
                    blob_key TEXT NOT NULL,
                    cid TEXT NOT NULL,
                    registered_at TEXT NOT NULL,
                    registered_by TEXT NOT NULL
                );
                """
            )

    @staticmethod
    def _sha256_str(payload: str) -> str:
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    @classmethod
    def compute_merkle_root(cls, transactions: List[Dict[str, Any]]) -> str:
        if not transactions:
            return cls._sha256_str("EMPTY_BLOCK")
        hashes = [cls._sha256_str(json.dumps(tx, sort_keys=True)) for tx in transactions]
        while len(hashes) > 1:
            if len(hashes) % 2 == 1:
                hashes.append(hashes[-1])
            hashes = [
                cls._sha256_str(hashes[i] + hashes[i + 1])
                for i in range(0, len(hashes), 2)
            ]
        return hashes[0]

    @classmethod
    def sign_endorsement(cls, org: str, payload: str) -> str:
        key = cls._ORG_KEYS.get(org, b"tradechain-default-msp-key")
        return hmac.new(key, payload.encode("utf-8"), hashlib.sha256).hexdigest()

    @classmethod
    def compute_block_hash(
        cls,
        block_index: int,
        channel: str,
        timestamp: str,
        previous_hash: str,
        merkle_root: str,
        transactions: List[Dict[str, Any]],
        endorsements: List[Dict[str, str]],
    ) -> str:
        canonical = json.dumps(
            {
                "block_index": block_index,
                "channel": channel,
                "timestamp": timestamp,
                "previous_hash": previous_hash,
                "merkle_root": merkle_root,
                "transactions": transactions,
                "endorsements": endorsements,
            },
            sort_keys=True,
        )
        return cls._sha256_str(canonical)

    def _ensure_genesis_block(self) -> None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM blocks").fetchone()
            if row["cnt"] == 0:
                ts = datetime.now(timezone.utc).isoformat()
                txs = [
                    {
                        "tx_id": "TX-GENESIS-000",
                        "tx_type": "CHANNEL_GENESIS",
                        "actor_id": "ORDERER-001",
                        "actor_role": "ORDERER",
                        "org": "OrdererMSP",
                        "consignment_id": None,
                        "payload": {"channel": self.CHANNEL_NAME, "protocol": "TradeChain-v1"},
                        "timestamp": ts,
                    }
                ]
                merkle = self.compute_merkle_root(txs)
                endorsements = [
                    {
                        "org": "OrdererMSP",
                        "signature": self.sign_endorsement("OrdererMSP", merkle),
                    }
                ]
                prev = "0" * 64
                bhash = self.compute_block_hash(0, self.CHANNEL_NAME, ts, prev, merkle, txs, endorsements)
                conn.execute(
                    """
                    INSERT INTO blocks (
                        block_index, channel, timestamp, previous_hash,
                        merkle_root, transactions_json, endorsements_json, block_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (0, self.CHANNEL_NAME, ts, prev, merkle, json.dumps(txs), json.dumps(endorsements), bhash),
                )

    def commit_transaction(
        self,
        tx_type: str,
        actor: Dict[str, str],
        consignment_id: Optional[str],
        payload: Dict[str, Any],
        endorse_orgs: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Commit a smart-contract transaction into a new block on the permissioned ledger."""
        with self._lock, self._connect() as conn:
            last = conn.execute(
                "SELECT block_index, block_hash FROM blocks ORDER BY block_index DESC LIMIT 1"
            ).fetchone()
            next_index = (last["block_index"] + 1) if last else 0
            previous_hash = last["block_hash"] if last else ("0" * 64)
            ts = datetime.now(timezone.utc).isoformat()
            tx_id = f"TX-{next_index:04d}-{uuid.uuid4().hex[:8].upper()}"

            tx = {
                "tx_id": tx_id,
                "tx_type": tx_type,
                "actor_id": actor["actor_id"],
                "actor_role": actor["role"],
                "org": actor["org"],
                "peer": actor.get("peer", ""),
                "consignment_id": consignment_id,
                "payload": payload,
                "timestamp": ts,
            }
            txs = [tx]
            merkle = self.compute_merkle_root(txs)
            orgs = endorse_orgs or [actor["org"], "OrdererMSP"]
            endorsements = [
                {"org": org, "signature": self.sign_endorsement(org, f"{tx_id}:{merkle}")}
                for org in orgs
            ]
            bhash = self.compute_block_hash(
                next_index, self.CHANNEL_NAME, ts, previous_hash, merkle, txs, endorsements
            )

            conn.execute(
                """
                INSERT INTO blocks (
                    block_index, channel, timestamp, previous_hash,
                    merkle_root, transactions_json, endorsements_json, block_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    next_index,
                    self.CHANNEL_NAME,
                    ts,
                    previous_hash,
                    merkle,
                    json.dumps(txs),
                    json.dumps(endorsements),
                    bhash,
                ),
            )
            return {
                "block_index": next_index,
                "block_hash": bhash,
                "previous_hash": previous_hash,
                "merkle_root": merkle,
                "tx_id": tx_id,
                "endorsements": endorsements,
                "transaction": tx,
            }

    def commit_batch_transactions(
        self,
        transactions: List[Dict[str, Any]],
        endorse_orgs: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Commit a batch of transactions into one block (used for throughput evaluation)."""
        with self._lock, self._connect() as conn:
            last = conn.execute(
                "SELECT block_index, block_hash FROM blocks ORDER BY block_index DESC LIMIT 1"
            ).fetchone()
            next_index = (last["block_index"] + 1) if last else 0
            previous_hash = last["block_hash"] if last else ("0" * 64)
            ts = datetime.now(timezone.utc).isoformat()
            merkle = self.compute_merkle_root(transactions)
            orgs = endorse_orgs or ["CustomsMSP", "OrdererMSP"]
            endorsements = [
                {"org": org, "signature": self.sign_endorsement(org, merkle)}
                for org in orgs
            ]
            bhash = self.compute_block_hash(
                next_index, self.CHANNEL_NAME, ts, previous_hash, merkle, transactions, endorsements
            )
            conn.execute(
                """
                INSERT INTO blocks (
                    block_index, channel, timestamp, previous_hash,
                    merkle_root, transactions_json, endorsements_json, block_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    next_index,
                    self.CHANNEL_NAME,
                    ts,
                    previous_hash,
                    merkle,
                    json.dumps(transactions),
                    json.dumps(endorsements),
                    bhash,
                ),
            )
            return {
                "block_index": next_index,
                "block_hash": bhash,
                "tx_count": len(transactions),
                "merkle_root": merkle,
            }

    def save_consignment_state(self, consignment: Dict[str, Any]) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO world_state (consignment_id, state_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(consignment_id) DO UPDATE SET
                    state_json = excluded.state_json,
                    updated_at = excluded.updated_at
                """,
                (
                    consignment["consignment_id"],
                    json.dumps(consignment),
                    datetime.now(timezone.utc).isoformat(),
                ),
            )

    def get_consignment_state(self, consignment_id: str) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT state_json FROM world_state WHERE consignment_id = ?",
                (consignment_id,),
            ).fetchone()
            return json.loads(row["state_json"]) if row else None

    def list_consignments(self) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT state_json FROM world_state ORDER BY updated_at DESC"
            ).fetchall()
            return [json.loads(r["state_json"]) for r in rows]

    def register_doc_hash(
        self,
        sha256: str,
        consignment_id: str,
        doc_type: str,
        blob_key: str,
        cid: str,
        actor_id: str,
    ) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO document_hashes (
                    sha256, consignment_id, doc_type, blob_key, cid, registered_at, registered_by
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sha256,
                    consignment_id,
                    doc_type,
                    blob_key,
                    cid,
                    datetime.now(timezone.utc).isoformat(),
                    actor_id,
                ),
            )

    def find_doc_hash(self, sha256: str) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM document_hashes WHERE sha256 = ?", (sha256,)
            ).fetchone()
            return dict(row) if row else None

    def log_audit_event(
        self,
        actor_id: str,
        actor_role: str,
        action: str,
        status: str,
        detail: str,
        consignment_id: Optional[str] = None,
        tx_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        event = {
            "event_id": f"AUD-{uuid.uuid4().hex[:10].upper()}",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "actor_id": actor_id,
            "actor_role": actor_role,
            "action": action,
            "consignment_id": consignment_id,
            "status": status,
            "detail": detail,
            "tx_id": tx_id,
        }
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_events (
                    event_id, timestamp, actor_id, actor_role, action,
                    consignment_id, status, detail, tx_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event["event_id"],
                    event["timestamp"],
                    event["actor_id"],
                    event["actor_role"],
                    event["action"],
                    event["consignment_id"],
                    event["status"],
                    event["detail"],
                    event["tx_id"],
                ),
            )
        return event

    def get_audit_trail(
        self, consignment_id: Optional[str] = None, limit: int = 200
    ) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if consignment_id:
                rows = conn.execute(
                    "SELECT * FROM audit_events WHERE consignment_id = ? ORDER BY timestamp DESC LIMIT ?",
                    (consignment_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM audit_events ORDER BY timestamp DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]

    def get_blocks(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM blocks ORDER BY block_index DESC LIMIT ?", (limit,)
            ).fetchall()
            blocks = []
            for r in rows:
                blocks.append(
                    {
                        "block_index": r["block_index"],
                        "channel": r["channel"],
                        "timestamp": r["timestamp"],
                        "previous_hash": r["previous_hash"],
                        "merkle_root": r["merkle_root"],
                        "transactions": json.loads(r["transactions_json"]),
                        "endorsements": json.loads(r["endorsements_json"]),
                        "block_hash": r["block_hash"],
                    }
                )
            return blocks

    def verify_chain(self) -> Dict[str, Any]:
        """Recompute all Merkle roots, block hashes, and chain links to detect tampering."""
        started = time.perf_counter()
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM blocks ORDER BY block_index ASC"
            ).fetchall()

        issues: List[Dict[str, Any]] = []
        prev_hash = "0" * 64
        total_txs = 0

        for r in rows:
            idx = r["block_index"]
            txs = json.loads(r["transactions_json"])
            endorsements = json.loads(r["endorsements_json"])
            total_txs += len(txs)

            if r["previous_hash"] != prev_hash:
                issues.append(
                    {
                        "block_index": idx,
                        "reason": f"Broken chain link: previous_hash {r['previous_hash'][:12]}... != expected {prev_hash[:12]}...",
                    }
                )

            expected_merkle = self.compute_merkle_root(txs)
            if r["merkle_root"] != expected_merkle:
                issues.append(
                    {
                        "block_index": idx,
                        "reason": "Merkle root mismatch (transaction payload altered)",
                    }
                )

            expected_hash = self.compute_block_hash(
                idx,
                r["channel"],
                r["timestamp"],
                r["previous_hash"],
                r["merkle_root"],
                txs,
                endorsements,
            )
            if r["block_hash"] != expected_hash:
                issues.append(
                    {
                        "block_index": idx,
                        "reason": f"Block hash mismatch: stored {r['block_hash'][:12]}... != computed {expected_hash[:12]}...",
                    }
                )

            prev_hash = r["block_hash"]

        elapsed_ms = round((time.perf_counter() - started) * 1000, 3)
        return {
            "valid": len(issues) == 0,
            "blocks_verified": len(rows),
            "transactions_verified": total_txs,
            "verification_time_ms": elapsed_ms,
            "issues": issues,
        }

    def simulate_ledger_tamper(self, block_index: int) -> bool:
        """Directly mutate a stored block's transaction JSON without updating hashes (for tamper demo)."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT transactions_json FROM blocks WHERE block_index = ?",
                (block_index,),
            ).fetchone()
            if not row:
                return False
            txs = json.loads(row["transactions_json"])
            if txs:
                txs[0]["tampered_note"] = "ILLEGAL_DUTY_MODIFICATION"
            conn.execute(
                "UPDATE blocks SET transactions_json = ? WHERE block_index = ?",
                (json.dumps(txs), block_index),
            )
            return True

    def repair_tamper_demo(self, block_index: int) -> bool:
        """Restore a block that was mutated during a tamper simulation demo."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT transactions_json FROM blocks WHERE block_index = ?",
                (block_index,),
            ).fetchone()
            if not row:
                return False
            txs = json.loads(row["transactions_json"])
            for tx in txs:
                tx.pop("tampered_note", None)
            conn.execute(
                "UPDATE blocks SET transactions_json = ? WHERE block_index = ?",
                (json.dumps(txs), block_index),
            )
            return True
