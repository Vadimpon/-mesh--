"""
Программный модуль узла распределённой сети (mesh-узла).
Реализует:
- Обработку протокольных JSON-сообщений по TCP;
- Валидацию привязки «имя-ключ»;
- Выдачу поручительств (endorsements) и подписей подтверждения блоков PoAh;
- Распространение (gossip) подтверждённых блоков по mesh-сети.
"""

import time
from typing import Dict, List, Tuple, Any, Optional

from ap_verifier.core.blockchain import (
    PoAhBlockchain,
    Transaction,
    Block,
    TX_REGISTER_AP,
    TX_REVOKE_AP,
    TX_AUTH_EVENT,
    TX_HEARTBEAT,
    QUORUM_REQUIRED,
)
from ap_verifier.network.tcp_transport import JSONTCPNodeServer, tcp_request
from ap_verifier.utils.logger import SecurityEventLogger


class MeshNode:
    def __init__(
        self,
        node_id: str,
        priv_key: int,
        pub_key: str,
        all_node_pubkeys: Dict[str, str],
        host: str = "127.0.0.1",
        port: int = 0,
        logger: Optional[SecurityEventLogger] = None,
    ):
        self.node_id = node_id
        self.priv_key = priv_key
        self.pub_key = pub_key
        self.blockchain = PoAhBlockchain(all_node_pubkeys)
        self.peers: Dict[str, Tuple[str, int]] = {}
        self.logger = logger or SecurityEventLogger()
        self.server = JSONTCPNodeServer(host, port, self._handle_message)

    @property
    def address(self) -> Tuple[str, int]:
        return (self.server.host, self.server.port)

    def start(self) -> None:
        self.server.start()

    def stop(self) -> None:
        self.server.stop()

    def set_peers(self, peers: Dict[str, Tuple[str, int]]) -> None:
        self.peers = {nid: addr for nid, addr in peers.items() if nid != self.node_id}

    def _handle_message(self, msg: Dict[str, Any], addr: tuple) -> Dict[str, Any]:
        mtype = msg.get("type", "")

        if mtype == "PING":
            return {"type": "PONG", "node_id": self.node_id, "height": self.blockchain.height}

        if mtype == "GET_STATE":
            return {"type": "STATE", "node_id": self.node_id, "state": self.blockchain.export_state()}

        if mtype == "ENDORSE_TX":
            tx = Transaction.from_dict(msg["tx"])
            if not tx.verify_signature():
                return {"type": "ENDORSE_REJECTED", "reason": "Неверная подпись транзакции"}
            if self.node_id not in self.blockchain.get_trusted_nodes():
                return {"type": "ENDORSE_REJECTED", "reason": "Узел не входит в состав доверенных"}
            tx.add_endorsement(self.node_id, self.pub_key, self.priv_key)
            return {"type": "ENDORSED_TX", "endorsement": tx.endorsements[-1]}

        if mtype == "APPROVE_BLOCK":
            block = Block.from_dict(msg["block"])
            if self.node_id not in self.blockchain.get_trusted_nodes():
                return {"type": "APPROVAL_REJECTED", "reason": "Узел не входит в состав доверенных"}
            expected_pk = self.blockchain.identity_registry.get(block.proposer_id)
            if expected_pk != block.proposer_pubkey:
                return {"type": "APPROVAL_REJECTED", "reason": "Нарушение привязки «имя-ключ» создателя блока"}
            approval = block.sign_approval(self.node_id, self.pub_key, self.priv_key)
            return {"type": "BLOCK_APPROVED", "approval": approval}

        if mtype == "COMMIT_BLOCK":
            block = Block.from_dict(msg["block"])
            ok, reason, penalty_ev = self.blockchain.add_block(block)
            if penalty_ev:
                self.logger.log_event(
                    "TRUST", "PENALTY", "TRUST_PENALTY",
                    f"Узлу {penalty_ev['node_id']} начислен штраф -{penalty_ev['penalty']} баллов (рейтинг: {penalty_ev['new_score']})",
                    penalty_ev,
                )
            return {"type": "COMMIT_ACK", "ok": ok, "reason": reason, "height": self.blockchain.height}

        if mtype == "SUBMIT_TX":
            tx = Transaction.from_dict(msg["tx"])
            ok, reason = self.propose_and_commit_transactions([tx])
            return {"type": "SUBMIT_RESULT", "ok": ok, "reason": reason, "height": self.blockchain.height}

        return {"type": "ERROR", "reason": f"Неизвестный тип сообщения: {mtype}"}

    def _is_trusted(self) -> bool:
        return self.node_id in self.blockchain.get_trusted_nodes()

    def collect_endorsements(self, tx: Transaction) -> Transaction:
        """Собирает поручительства доверенных узлов (кворум >= 2 из 3)."""
        trusted = self.blockchain.get_trusted_nodes()
        if self.node_id in trusted:
            tx.add_endorsement(self.node_id, self.pub_key, self.priv_key)
        for nid in trusted:
            if nid == self.node_id or len(tx.endorsements) >= QUORUM_REQUIRED:
                continue
            peer_addr = self.peers.get(nid)
            if not peer_addr:
                continue
            try:
                resp = tcp_request(peer_addr[0], peer_addr[1], {"type": "ENDORSE_TX", "tx": tx.to_dict()})
                if resp.get("type") == "ENDORSED_TX":
                    tx.endorsements.append(resp["endorsement"])
            except Exception:
                continue
        return tx

    def propose_and_commit_transactions(self, txs: List[Transaction]) -> Tuple[bool, str]:
        """Формирует блок PoAh, собирает кворум подписей (2 из 3) и рассылает блок всем узлам."""
        block = Block(
            index=self.blockchain.height + 1,
            prev_hash=self.blockchain.tip_hash,
            timestamp=time.time(),
            proposer_id=self.node_id,
            proposer_pubkey=self.pub_key,
            transactions=[t.to_dict() for t in txs],
        )
        block.sign_proposer(self.priv_key)

        trusted = self.blockchain.get_trusted_nodes()
        if self.node_id in trusted:
            block.approvals.append(block.sign_approval(self.node_id, self.pub_key, self.priv_key))

        for nid in trusted:
            if nid == self.node_id or len(block.approvals) >= QUORUM_REQUIRED:
                continue
            peer_addr = self.peers.get(nid)
            if not peer_addr:
                continue
            try:
                resp = tcp_request(peer_addr[0], peer_addr[1], {"type": "APPROVE_BLOCK", "block": block.to_dict()})
                if resp.get("type") == "BLOCK_APPROVED":
                    block.approvals.append(resp["approval"])
            except Exception:
                continue

        ok, reason, penalty_ev = self.blockchain.add_block(block)
        if penalty_ev:
            self.logger.log_event(
                "TRUST", "PENALTY", "TRUST_PENALTY",
                f"Узлу {penalty_ev['node_id']} начислен штраф -{penalty_ev['penalty']} баллов",
                penalty_ev,
            )
        if not ok:
            return False, reason

        for nid, peer_addr in self.peers.items():
            try:
                tcp_request(peer_addr[0], peer_addr[1], {"type": "COMMIT_BLOCK", "block": block.to_dict()})
            except Exception:
                continue

        return True, f"Блок #{block.index} подтверждён кворумом ({len(block.approvals)}/{len(trusted)})"

    def register_access_point(
        self,
        ssid: str,
        bssid: str,
        ap_id: str,
        ap_pubkey: str,
        ttl_seconds: int = 3600,
    ) -> Tuple[bool, str]:
        """Создаёт транзакцию REGISTER_AP, собирает поручительства и фиксирует сертификат в блоке."""
        if not self._is_trusted():
            reason = f"Узел {self.node_id} не входит в состав доверенных и не может инициировать регистрацию"
            self.logger.log_event(
                "REGISTRY", "FAILURE", "REGISTER_FAILED", reason,
                {"ssid": ssid, "bssid": bssid, "ap_id": ap_id, "ttl_seconds": ttl_seconds},
            )
            return False, reason
        tx = Transaction(
            tx_type=TX_REGISTER_AP,
            sender_id=self.node_id,
            sender_pubkey=self.pub_key,
            timestamp=time.time(),
            payload={
                "ssid": ssid,
                "bssid": bssid.lower(),
                "ap_id": ap_id,
                "ap_pubkey": ap_pubkey,
                "ttl_seconds": int(ttl_seconds),
            },
        )
        tx.sign(self.priv_key)
        self.collect_endorsements(tx)
        # Ранняя проверка кворума поручительств до сбора подписей блока
        if len(tx.endorsements) < QUORUM_REQUIRED:
            reason = f"Недостаточно поручительств доверенных узлов ({len(tx.endorsements)}/{QUORUM_REQUIRED})"
            self.logger.log_event(
                "REGISTRY", "FAILURE", "REGISTER_FAILED", reason,
                {"ssid": ssid, "bssid": bssid, "ap_id": ap_id, "ttl_seconds": ttl_seconds},
            )
            return False, reason
        ok, reason = self.propose_and_commit_transactions([tx])
        self.logger.log_event(
            "REGISTRY",
            "SUCCESS" if ok else "FAILURE",
            "REGISTER_AP" if ok else "REGISTER_FAILED",
            f"Регистрация ТД {ssid} ({bssid}): {reason}",
            {"ssid": ssid, "bssid": bssid, "ap_id": ap_id, "ttl_seconds": ttl_seconds},
        )
        return ok, reason

    def revoke_access_point(self, bssid: str, reason_text: str = "Компрометация ключа ТД") -> Tuple[bool, str]:
        """Отзывает сертификат точки доступа в блокчейн-реестре."""
        if not self._is_trusted():
            reason = f"Узел {self.node_id} не входит в состав доверенных и не может отзывать сертификаты"
            self.logger.log_event(
                "REGISTRY", "FAILURE", "REVOKE_FAILED", reason,
                {"bssid": bssid, "reason": reason_text},
            )
            return False, reason
        tx = Transaction(
            tx_type=TX_REVOKE_AP,
            sender_id=self.node_id,
            sender_pubkey=self.pub_key,
            timestamp=time.time(),
            payload={"bssid": bssid.lower(), "reason": reason_text},
        )
        tx.sign(self.priv_key)
        ok, reason = self.propose_and_commit_transactions([tx])
        self.logger.log_event(
            "REGISTRY",
            "REVOKED" if ok else "FAILURE",
            "REVOKE_AP" if ok else "REVOKE_FAILED",
            f"Отзыв сертификата ТД {bssid}: {reason}",
            {"bssid": bssid, "reason": reason_text},
        )
        return ok, reason

    def send_heartbeat(self) -> Tuple[bool, str]:
        tx = Transaction(
            tx_type=TX_HEARTBEAT,
            sender_id=self.node_id,
            sender_pubkey=self.pub_key,
            timestamp=time.time(),
            payload={"status": "ALIVE", "height": self.blockchain.height},
        )
        tx.sign(self.priv_key)
        return self.propose_and_commit_transactions([tx])