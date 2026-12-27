"""
Клиентское приложение верификации точек доступа на прикладном уровне.
Реализует:
- Синхронизацию локальной копии блокчейн-реестра с mesh-узлом;
- Взаимную аутентификацию «вызов-ответ» с проверкой ЭЦП, срока TTL и статуса отзыва;
- Защиту от replay-атак;
- Установление защищённого канала (гаммирование SHA-256 + HMAC-SHA256) либо блокировку
  прикладного обмена при неуспешной проверке.
"""

import time
from typing import Tuple, Optional, Dict, Any

from ap_verifier.core.auth_protocol import (
    ClientAuthInitiator,
    VerificationResult,
    ERR_PROTOCOL_ERROR,
    ERROR_DESCRIPTIONS,
)
from ap_verifier.core.blockchain import PoAhBlockchain, Transaction, TX_AUTH_EVENT
from ap_verifier.core.crypto import generate_keypair
from ap_verifier.network.tcp_transport import tcp_request
from ap_verifier.utils.logger import SecurityEventLogger


class VerifierClient:
    def __init__(
        self,
        client_id: str,
        initial_node_pubkeys: Dict[str, str],
        mesh_peer: Tuple[str, int],
        logger: Optional[SecurityEventLogger] = None,
    ):
        self.client_id = client_id
        self.priv_key, self.pub_key = generate_keypair()
        self.mesh_peer = mesh_peer
        self.blockchain = PoAhBlockchain(initial_node_pubkeys)
        self.initiator = ClientAuthInitiator(client_id, self.priv_key, self.pub_key, self.blockchain)
        self.logger = logger or SecurityEventLogger()
        self.active_channel = None

    def sync_registry(self) -> bool:
        """Синхронизирует локальную копию блокчейн-реестра с узлом mesh-сети."""
        resp = tcp_request(self.mesh_peer[0], self.mesh_peer[1], {"type": "GET_STATE"})
        if resp.get("type") != "STATE":
            return False
        return self.blockchain.sync_from_state(resp["state"])

    def connect_and_verify(
        self,
        ap_host: str,
        ap_port: int,
        ssid: str,
        bssid: str,
        record_auth_tx: bool = True,
        forced_nonce: Optional[str] = None,
    ) -> VerificationResult:
        """
        Выполняет полный цикл верификации точки доступа:
        1. Синхронизация локальной копии реестра;
        2. Взаимная аутентификация «вызов-ответ» с ЭЦП;
        3. Выработка сеансового ключа ECDH;
        4. Фиксация события аутентификации в блокчейн-реестре (при успехе).
        """
        t0 = time.perf_counter()
        self.active_channel = None

        try:
            synced = self.sync_registry()
            if not synced:
                res = VerificationResult(
                    False, ERR_PROTOCOL_ERROR, "Не удалось синхронизировать реестр с mesh-узлом",
                    ssid, bssid, (time.perf_counter() - t0) * 1000.0
                )
                self._log_result(res)
                return res

            hello = self.initiator.build_hello(ssid, bssid, forced_nonce=forced_nonce)
            ap_resp = tcp_request(ap_host, ap_port, hello)

            if ap_resp.get("type") == "AUTH_ERROR":
                code = ap_resp.get("code", ERR_PROTOCOL_ERROR)
                res = VerificationResult(
                    False, code, ERROR_DESCRIPTIONS.get(code, ap_resp.get("reason", "Ошибка ТД")),
                    ssid, bssid, (time.perf_counter() - t0) * 1000.0
                )
                self._log_result(res)
                return res

            res = self.initiator.verify_ap_response(hello, ap_resp, t0)
            if res.success:
                self.active_channel = res.session_channel
                if record_auth_tx:
                    self._submit_auth_event_tx(res)
            self._log_result(res)
            return res

        except Exception as exc:
            res = VerificationResult(
                False, ERR_PROTOCOL_ERROR, f"Сетевая ошибка: {exc}",
                ssid, bssid, (time.perf_counter() - t0) * 1000.0
            )
            self._log_result(res)
            return res

    def _submit_auth_event_tx(self, res: VerificationResult) -> None:
        tx = Transaction(
            tx_type=TX_AUTH_EVENT,
            sender_id=self.client_id,
            sender_pubkey=self.pub_key,
            timestamp=time.time(),
            payload={
                "client_id": self.client_id,
                "ssid": res.ssid,
                "bssid": res.bssid,
                "ap_id": res.ap_id,
                "duration_ms": round(res.duration_ms, 3),
            },
        )
        tx.sign(self.priv_key)
        try:
            tcp_request(self.mesh_peer[0], self.mesh_peer[1], {"type": "SUBMIT_TX", "tx": tx.to_dict()})
        except Exception:
            pass

    def send_user_data(self, ap_host: str, ap_port: int, message: str) -> Tuple[bool, str]:
        """Передаёт пользовательские данные только при наличии верифицированного защищённого канала."""
        if self.active_channel is None:
            return False, "БЛОКИРОВКА: передача данных запрещена (точка доступа не прошла верификацию)"
        packet = self.active_channel.encrypt(message.encode("utf-8"))
        try:
            resp = tcp_request(
                ap_host, ap_port,
                {"type": "SECURE_DATA", "client_id": self.client_id, "packet": packet}
            )
        except Exception as exc:
            return False, f"Сетевая ошибка при передаче данных: {exc}"
        if resp.get("type") != "SECURE_ACK":
            return False, f"Отказ точки доступа: {resp.get('reason')}"
        try:
            ack_plain = self.active_channel.decrypt(resp["packet"]).decode("utf-8")
        except Exception as exc:
            return False, f"Ошибка расшифровки подтверждения: {exc}"
        return True, ack_plain

    def _log_result(self, res: VerificationResult) -> None:
        self.logger.log_event(
            category="AUTH",
            status="SUCCESS" if res.success else "DENIED",
            code=res.code,
            message=f"[{res.ssid} / {res.bssid}] {res.description} ({res.duration_ms:.2f} мс)",
            details={
                "client_id": self.client_id,
                "ssid": res.ssid,
                "bssid": res.bssid,
                "ap_id": res.ap_id,
                "duration_ms": round(res.duration_ms, 3),
            },
        )