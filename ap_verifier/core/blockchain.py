"""
Блокчейн-реестр сертификатов точек доступа с механизмом консенсуса
Proof-of-Authority-History (PoAh) и моделью доверия узлов.
"""

import hashlib
import json
import threading
import time
from collections import deque
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional, Tuple, Any

from ap_verifier.core.crypto import ecdsa_sign, ecdsa_verify

TX_REGISTER_AP = "REGISTER_AP"
TX_REVOKE_AP = "REVOKE_AP"
TX_AUTH_EVENT = "AUTH_EVENT"
TX_HEARTBEAT = "HEARTBEAT"

INITIAL_TRUST_SCORE = 100
PENALTY_INVALID_BLOCK = 25
TRUST_EXIT_THRESHOLD = 60
TRUSTED_COMMITTEE_SIZE = 3
QUORUM_REQUIRED = 2
RING_BUFFER_CAPACITY = 200


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


@dataclass
class Transaction:
    tx_type: str
    sender_id: str
    sender_pubkey: str
    timestamp: float
    payload: Dict[str, Any]
    signature: str = ""
    endorsements: List[Dict[str, str]] = field(default_factory=list)
    tx_id: str = ""

    def signing_bytes(self) -> bytes:
        data = {
            "tx_type": self.tx_type,
            "sender_id": self.sender_id,
            "sender_pubkey": self.sender_pubkey,
            "timestamp": round(self.timestamp, 6),
            "payload": self.payload,
        }
        return canonical_json(data).encode("utf-8")

    def compute_id(self) -> str:
        raw = self.signing_bytes() + self.signature.encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def sign(self, priv_key: int) -> None:
        self.signature = ecdsa_sign(priv_key, self.signing_bytes())
        self.tx_id = self.compute_id()

    def add_endorsement(self, endorser_id: str, endorser_pubkey: str, endorser_priv_key: int) -> None:
        sig = ecdsa_sign(endorser_priv_key, self.signing_bytes())
        self.endorsements.append({
            "node_id": endorser_id,
            "pubkey": endorser_pubkey,
            "signature": sig,
        })

    def verify_signature(self) -> bool:
        if not self.signature:
            return False
        return ecdsa_verify(self.sender_pubkey, self.signing_bytes(), self.signature)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Transaction":
        return cls(**d)


@dataclass
class Block:
    index: int
    prev_hash: str
    timestamp: float
    proposer_id: str
    proposer_pubkey: str
    transactions: List[Dict[str, Any]]
    proposer_signature: str = ""
    approvals: List[Dict[str, str]] = field(default_factory=list)
    block_hash: str = ""

    def header_bytes(self) -> bytes:
        data = {
            "index": self.index,
            "prev_hash": self.prev_hash,
            "timestamp": round(self.timestamp, 6),
            "proposer_id": self.proposer_id,
            "proposer_pubkey": self.proposer_pubkey,
            "transactions": self.transactions,
        }
        return canonical_json(data).encode("utf-8")

    def compute_hash(self) -> str:
        return hashlib.sha256(self.header_bytes()).hexdigest()

    def sign_proposer(self, priv_key: int) -> None:
        self.block_hash = self.compute_hash()
        self.proposer_signature = ecdsa_sign(priv_key, self.block_hash.encode("utf-8"))

    def sign_approval(self, validator_id: str, validator_pubkey: str, priv_key: int) -> Dict[str, str]:
        if not self.block_hash:
            self.block_hash = self.compute_hash()
        sig = ecdsa_sign(priv_key, self.block_hash.encode("utf-8"))
        return {"node_id": validator_id, "pubkey": validator_pubkey, "signature": sig}

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Block":
        return cls(**d)


@dataclass
class APCertificate:
    ssid: str
    bssid: str
    ap_id: str
    ap_pubkey: str
    issued_at: float
    ttl_seconds: int
    expires_at: float
    endorsers: List[str]
    revoked: bool = False
    revoked_at: Optional[float] = None
    revoke_reason: Optional[str] = None

    def is_expired(self, now: Optional[float] = None) -> bool:
        t = time.time() if now is None else now
        return t >= self.expires_at

    def status(self, now: Optional[float] = None) -> str:
        if self.revoked:
            return "REVOKED"
        if self.is_expired(now):
            return "EXPIRED"
        return "TRUSTED"

    def to_dict(self) -> dict:
        return asdict(self)


class PoAhBlockchain:
    def __init__(self, initial_nodes: Dict[str, str]):
        self._lock = threading.RLock()
        self.identity_registry: Dict[str, str] = dict(initial_nodes)
        self.trust_scores: Dict[str, int] = {nid: INITIAL_TRUST_SCORE for nid in sorted(initial_nodes.keys())}
        sorted_nodes = sorted(initial_nodes.keys())
        self.trusted_committee: List[str] = sorted_nodes[:TRUSTED_COMMITTEE_SIZE]
        self.chain_index: List[Tuple[int, str]] = []
        self.block_buffer: deque = deque(maxlen=RING_BUFFER_CAPACITY)
        self.certificates: Dict[str, APCertificate] = {}
        self.auth_events_count: int = 0
        self.total_tx_count: int = 0
        self.trust_history: List[Dict[str, Any]] = []
        self._init_genesis(sorted_nodes)

    def _init_genesis(self, sorted_nodes: List[str]) -> None:
        genesis_tx = {
            "tx_type": "GENESIS",
            "sender_id": "SYSTEM",
            "sender_pubkey": "00" * 33,
            "timestamp": 1736899200.0,
            "payload": {
                "network": "PGU-AP-VERIFIER-POAH-V1",
                "nodes": {nid: self.identity_registry[nid] for nid in sorted_nodes},
                "quorum": QUORUM_REQUIRED,
                "committee_size": TRUSTED_COMMITTEE_SIZE,
            },
            "signature": "00" * 64,
            "endorsements": [],
            "tx_id": hashlib.sha256(b"GENESIS_TX_PGU_2026").hexdigest(),
        }
        genesis = Block(
            index=0,
            prev_hash="0" * 64,
            timestamp=1736899200.0,
            proposer_id="SYSTEM",
            proposer_pubkey="00" * 33,
            transactions=[genesis_tx],
        )
        genesis.block_hash = genesis.compute_hash()
        self.chain_index.append((0, genesis.block_hash))
        self.block_buffer.append(genesis)
        self.total_tx_count = 1

    @property
    def height(self) -> int:
        with self._lock:
            return self.chain_index[-1][0]

    @property
    def tip_hash(self) -> str:
        with self._lock:
            return self.chain_index[-1][1]

    def get_trusted_nodes(self) -> List[str]:
        with self._lock:
            return list(self.trusted_committee)

    def _recompute_committee(self) -> List[str]:
        candidates = [
            nid for nid in sorted(self.trust_scores.keys())
            if self.trust_scores[nid] >= TRUST_EXIT_THRESHOLD
        ]
        candidates.sort(key=lambda n: (-self.trust_scores[n], n))
        return candidates[:TRUSTED_COMMITTEE_SIZE]

    def _penalize_node(self, node_id: str, reason: str) -> Optional[Dict[str, Any]]:
        if node_id not in self.trust_scores:
            return None
        old_score = self.trust_scores[node_id]
        new_score = max(0, old_score - PENALTY_INVALID_BLOCK)
        self.trust_scores[node_id] = new_score

        evicted = False
        replacement = None
        if node_id in self.trusted_committee and new_score < TRUST_EXIT_THRESHOLD:
            self.trusted_committee.remove(node_id)
            evicted = True
            candidates = [
                nid for nid in sorted(self.trust_scores.keys())
                if nid not in self.trusted_committee and self.trust_scores[nid] >= TRUST_EXIT_THRESHOLD
            ]
            if candidates:
                candidates.sort(key=lambda n: (-self.trust_scores[n], n))
                replacement = candidates[0]
                self.trusted_committee.append(replacement)

        event = {
            "timestamp": time.time(),
            "node_id": node_id,
            "old_score": old_score,
            "new_score": new_score,
            "penalty": PENALTY_INVALID_BLOCK,
            "reason": reason,
            "evicted": evicted,
            "replacement": replacement,
            "trusted_committee": list(self.trusted_committee),
        }
        self.trust_history.append(event)
        return event

    def validate_identity_binding(self, node_id: str, pubkey: str) -> bool:
        expected = self.identity_registry.get(node_id)
        if expected is not None:
            return expected == pubkey
        for cert in self.certificates.values():
            if cert.ap_id == node_id:
                return cert.ap_pubkey == pubkey
        return False

    def _valid_endorsers(self, tx: Transaction) -> List[str]:
        """Возвращает список доверенных узлов, чьи поручительства валидны по подписи и ключу."""
        valid = []
        for end in tx.endorsements:
            nid = end.get("node_id", "")
            pk = end.get("pubkey", "")
            sig = end.get("signature", "")
            if nid not in self.trusted_committee:
                continue
            if self.identity_registry.get(nid) != pk:
                continue
            if not ecdsa_verify(pk, tx.signing_bytes(), sig):
                continue
            valid.append(nid)
        return valid

    def validate_transaction(self, tx: Transaction) -> Tuple[bool, str]:
        if not tx.verify_signature():
            return False, "Недействительная ЭЦП транзакции"

        if tx.tx_type == TX_REGISTER_AP:
            if tx.sender_id in self.identity_registry:
                if self.identity_registry[tx.sender_id] != tx.sender_pubkey:
                    return False, "Нарушение привязки «имя-ключ» инициатора регистрации"
            required_fields = {"ssid", "bssid", "ap_id", "ap_pubkey", "ttl_seconds"}
            if not required_fields.issubset(tx.payload.keys()):
                return False, "В транзакции REGISTER_AP отсутствуют обязательные поля"
            bssid = tx.payload["bssid"].lower()
            existing = self.certificates.get(bssid)
            if existing is not None and not existing.revoked:
                return False, "Сертификат для данного BSSID уже существует и не отозван (требуется отзыв)"
            valid = self._valid_endorsers(tx)
            if len(valid) < QUORUM_REQUIRED:
                return False, f"Недостаточно поручительств доверенных узлов ({len(valid)}/{QUORUM_REQUIRED})"

        elif tx.tx_type == TX_REVOKE_AP:
            bssid = tx.payload.get("bssid", "").lower()
            if bssid not in self.certificates:
                return False, "Сертификат для отзыва не найден"

        return True, "OK"

    def add_block(self, block: Block) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
        with self._lock:
            if block.prev_hash != self.tip_hash:
                return False, "Несоответствие prev_hash текущей вершине цепочки", None
            if block.compute_hash() != block.block_hash:
                return False, "Несоответствие хеша блока его содержимому", None

            penalty_event = None
            expected_pk = self.identity_registry.get(block.proposer_id)
            if expected_pk is not None and expected_pk != block.proposer_pubkey:
                penalty_event = self._penalize_node(
                    block.proposer_id, "Нарушение привязки «имя-ключ» создателя блока"
                )
                return False, "Нарушение привязки «имя-ключ» создателя блока", penalty_event

            if not ecdsa_verify(block.proposer_pubkey, block.block_hash.encode("utf-8"),
                                block.proposer_signature):
                penalty_event = self._penalize_node(
                    block.proposer_id, "Недействительная подпись создателя блока"
                )
                return False, "Недействительная подпись создателя блока", penalty_event

            valid_approvals = set()
            for ap in block.approvals:
                nid = ap.get("node_id", "")
                pk = ap.get("pubkey", "")
                sig = ap.get("signature", "")
                if nid not in self.trusted_committee:
                    continue
                if self.identity_registry.get(nid) != pk:
                    continue
                if not ecdsa_verify(pk, block.block_hash.encode("utf-8"), sig):
                    continue
                valid_approvals.add(nid)
            if len(valid_approvals) < QUORUM_REQUIRED:
                return False, f"Недостаточно подписей доверенных узлов ({len(valid_approvals)}/{QUORUM_REQUIRED})", None

            temp_certs = dict(self.certificates)
            for tx_dict in block.transactions:
                tx = Transaction.from_dict(tx_dict)
                ok, reason = self.validate_transaction(tx)
                if not ok:
                    return False, f"Транзакция отклонена: {reason}", None
                if tx.tx_type == TX_REGISTER_AP:
                    p = tx.payload
                    # Поручители для сертификата — из подписей транзакции (без мутации payload!)
                    endorsers = self._valid_endorsers(tx)
                    cert = APCertificate(
                        ssid=p["ssid"],
                        bssid=p["bssid"].lower(),
                        ap_id=p["ap_id"],
                        ap_pubkey=p["ap_pubkey"],
                        issued_at=tx.timestamp,
                        ttl_seconds=int(p["ttl_seconds"]),
                        expires_at=tx.timestamp + int(p["ttl_seconds"]),
                        endorsers=list(endorsers),
                    )
                    temp_certs[cert.bssid] = cert
                elif tx.tx_type == TX_REVOKE_AP:
                    bssid = tx.payload.get("bssid", "").lower()
                    c = temp_certs.get(bssid)
                    if c is None:
                        return False, "Сертификат для отзыва не найден", None
                    c.revoked = True
                    c.revoked_at = tx.timestamp
                    c.revoke_reason = tx.payload.get("reason", "")
                elif tx.tx_type == TX_AUTH_EVENT:
                    self.auth_events_count += 1

            self.certificates = temp_certs
            self.chain_index.append((block.index, block.block_hash))
            self.block_buffer.append(block)
            self.total_tx_count += len(block.transactions)
            return True, f"Блок #{block.index} принят", penalty_event

    def get_certificate(self, bssid: str) -> Optional[APCertificate]:
        with self._lock:
            return self.certificates.get(bssid.lower())

    def find_certificates_by_ssid(self, ssid: str) -> List[APCertificate]:
        with self._lock:
            return [c for c in self.certificates.values() if c.ssid.strip() == ssid.strip()]

    def export_state(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "blocks": [b.to_dict() for b in self.block_buffer],
                "certificates": {k: v.to_dict() for k, v in self.certificates.items()},
                "trust_scores": dict(self.trust_scores),
                "trusted_committee": list(self.trusted_committee),
                "auth_events_count": self.auth_events_count,
                "total_tx_count": self.total_tx_count,
            }

    def sync_from_state(self, state: Dict[str, Any]) -> bool:
        """
        Синхронизирует локальную копию с состоянием mesh-узла и проверяет целостность цепочки
        (требование ТЗ, п. 1 конвейера верификации):
        - целостность каждого блока (compute_hash == block_hash);
        - связность соседних блоков буфера (prev_hash текущего == block_hash предыдущего).
        Первый блок буфера может быть не генезисом (кольцевой буфер на 200 блоков) —
        для него проверяется только целостность.
        """
        with self._lock:
            raw_blocks = state.get("blocks", [])
            if not raw_blocks:
                return False

            blocks: List[Block] = []
            expected_prev: Optional[str] = None
            for blk in raw_blocks:
                try:
                    b = Block.from_dict(blk)
                except Exception:
                    return False
                if b.compute_hash() != b.block_hash:
                    return False
                if expected_prev is not None and b.prev_hash != expected_prev:
                    return False
                expected_prev = b.block_hash
                blocks.append(b)

            self.certificates = {
                k: APCertificate(**v) for k, v in state.get("certificates", {}).items()
            }
            self.trust_scores = dict(state.get("trust_scores", self.trust_scores))
            self.trusted_committee = self._recompute_committee()
            self.auth_events_count = int(state.get("auth_events_count", 0))
            self.total_tx_count = int(state.get("total_tx_count", self.total_tx_count))
            self.chain_index = [(b.index, b.block_hash) for b in blocks]
            self.block_buffer = deque(blocks[-RING_BUFFER_CAPACITY:], maxlen=RING_BUFFER_CAPACITY)
            return True

    def estimate_memory_bytes(self) -> int:
        buf_bytes = len(canonical_json([b.to_dict() for b in self.block_buffer]).encode("utf-8"))
        idx_bytes = sum(len(h) + 8 for _, h in self.chain_index)
        cert_bytes = len(canonical_json({k: v.to_dict() for k, v in self.certificates.items()}).encode("utf-8"))
        return buf_bytes + idx_bytes + cert_bytes