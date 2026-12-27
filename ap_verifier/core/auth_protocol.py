"""
Модуль протокола взаимной аутентификации «вызов-ответ» (Challenge-Response)
с формированием диагностических кодов отказа.

Диагностические коды отказа (по ТЗ):
- ERR_SIGNATURE_MISMATCH: несоответствие подписи ключу сертификата (клонированная ТД);
- ERR_NOT_IN_REGISTRY: отсутствие записи в реестре (несанкционированная ТД);
- ERR_REPLAY_DETECTED: повторное использование одноразового вызова (replay-атака);
- ERR_IDENTITY_KEY_MISMATCH: несоответствие имени узла его ключу (нарушение привязки «имя-ключ»);
- ERR_CERT_REVOKED: сертификат точки доступа отозван;
- ERR_CERT_EXPIRED: срок действия (TTL) сертификата точки доступа истёк;
- ERR_ENDORSEMENT_QUORUM: недостаточно поручительств доверенных узлов (кворум < 2 из 3).
"""

import time
from dataclasses import dataclass
from typing import Optional, Dict, Any

from ap_verifier.core.blockchain import PoAhBlockchain, QUORUM_REQUIRED
from ap_verifier.core.crypto import (
    ecdsa_sign,
    ecdsa_verify,
    ecdh_derive_session_key,
    NonceTracker,
    SecureStreamChannel,
)

CODE_OK = "OK"
ERR_SIGNATURE_MISMATCH = "ERR_SIGNATURE_MISMATCH"
ERR_NOT_IN_REGISTRY = "ERR_NOT_IN_REGISTRY"
ERR_REPLAY_DETECTED = "ERR_REPLAY_DETECTED"
ERR_IDENTITY_KEY_MISMATCH = "ERR_IDENTITY_KEY_MISMATCH"
ERR_CERT_REVOKED = "ERR_CERT_REVOKED"
ERR_CERT_EXPIRED = "ERR_CERT_EXPIRED"
ERR_ENDORSEMENT_QUORUM = "ERR_ENDORSEMENT_QUORUM"
ERR_PROTOCOL_ERROR = "ERR_PROTOCOL_ERROR"

ERROR_DESCRIPTIONS = {
    CODE_OK: "Успешная взаимная аутентификация и установка защищённого канала",
    ERR_SIGNATURE_MISMATCH: "Несоответствие подписи ключу сертификата (клонированная точка доступа)",
    ERR_NOT_IN_REGISTRY: "Отсутствие записи в реестре (несанкционированная точка доступа)",
    ERR_REPLAY_DETECTED: "Повторное использование одноразового вызова (replay-атака)",
    ERR_IDENTITY_KEY_MISMATCH: "Несоответствие имени узла его ключу (нарушение привязки «имя-ключ»)",
    ERR_CERT_REVOKED: "Сертификат точки доступа отозван в блокчейн-реестре",
    ERR_CERT_EXPIRED: "Истёк срок действия (TTL) сертификата точки доступа",
    ERR_ENDORSEMENT_QUORUM: "Недостаточно поручительств доверенных узлов (кворум < 2 из 3)",
    ERR_PROTOCOL_ERROR: "Ошибка транспортного или прикладного протокола обмена",
}


def _is_valid_nonce(nonce: Any) -> bool:
    """Проверяет, что nonce — строка из 32 hex-символов (128 бит)."""
    if not isinstance(nonce, str) or len(nonce) != 32:
        return False
    try:
        bytes.fromhex(nonce)
    except ValueError:
        return False
    return True


@dataclass
class VerificationResult:
    success: bool
    code: str
    description: str
    ssid: str
    bssid: str
    duration_ms: float
    session_channel: Optional[SecureStreamChannel] = None
    ap_id: Optional[str] = None


class ClientAuthInitiator:
    """Клиентская сторона протокола взаимной аутентификации «вызов-ответ»."""

    def __init__(self, client_id: str, client_priv: int, client_pub: str, blockchain: PoAhBlockchain):
        self.client_id = client_id
        self.client_priv = client_priv
        self.client_pub = client_pub
        self.blockchain = blockchain
        self.nonce_tracker = NonceTracker()

    def build_hello(self, ssid: str, bssid: str, forced_nonce: Optional[str] = None) -> Dict[str, Any]:
        """Формирует первичный запрос аутентификации со 128-битным одноразовым вызовом."""
        if forced_nonce is not None:
            if not _is_valid_nonce(forced_nonce):
                raise ValueError("forced_nonce должен быть 32 hex-символа (128 бит)")
            client_nonce = forced_nonce
        else:
            client_nonce = NonceTracker.generate_nonce()
        msg = {
            "type": "AUTH_HELLO",
            "client_id": self.client_id,
            "client_pubkey": self.client_pub,
            "target_ssid": ssid,
            "target_bssid": bssid.lower(),
            "client_nonce": client_nonce,
            "timestamp": time.time(),
        }
        sign_payload = f"{self.client_id}:{ssid}:{bssid.lower()}:{client_nonce}".encode("utf-8")
        msg["client_sig"] = ecdsa_sign(self.client_priv, sign_payload)
        return msg

    def verify_ap_response(
        self,
        hello_msg: Dict[str, Any],
        resp_msg: Dict[str, Any],
        start_time: float,
    ) -> VerificationResult:
        """Выполняет верификацию ответа точки доступа и вырабатывает сеансовый ключ ECDH."""
        ssid = hello_msg["target_ssid"]
        bssid = hello_msg["target_bssid"].lower()
        client_nonce = hello_msg["client_nonce"]

        # 1. Защита от replay-атак на стороне клиента
        ap_nonce = resp_msg.get("ap_nonce", "")
        if not _is_valid_nonce(ap_nonce):
            return VerificationResult(
                False, ERR_REPLAY_DETECTED, ERROR_DESCRIPTIONS[ERR_REPLAY_DETECTED],
                ssid, bssid, (time.perf_counter() - start_time) * 1000.0
            )
        if not self.nonce_tracker.check_and_record(ap_nonce):
            return VerificationResult(
                False, ERR_REPLAY_DETECTED, ERROR_DESCRIPTIONS[ERR_REPLAY_DETECTED],
                ssid, bssid, (time.perf_counter() - start_time) * 1000.0
            )

        # 2. Поиск сертификата ТД в синхронизированном блокчейн-реестре
        cert = self.blockchain.get_certificate(bssid)
        if cert is None:
            return VerificationResult(
                False, ERR_NOT_IN_REGISTRY, ERROR_DESCRIPTIONS[ERR_NOT_IN_REGISTRY],
                ssid, bssid, (time.perf_counter() - start_time) * 1000.0
            )

        # 2a. Проверка кворума поручительств доверенных узлов (ТЗ, п. 2 конвейера)
        trusted = set(self.blockchain.get_trusted_nodes())
        valid_endorsers = [e for e in cert.endorsers if e in trusted]
        if len(valid_endorsers) < QUORUM_REQUIRED:
            return VerificationResult(
                False, ERR_ENDORSEMENT_QUORUM, ERROR_DESCRIPTIONS[ERR_ENDORSEMENT_QUORUM],
                ssid, bssid, (time.perf_counter() - start_time) * 1000.0, ap_id=cert.ap_id
            )

        # 3. Проверка привязки «имя узла (SSID / ap_id) — ключ сертификата»
        claimed_ap_id = resp_msg.get("ap_id", "")
        claimed_pubkey = resp_msg.get("ap_pubkey", "")
        if cert.ssid != ssid or cert.ap_id != claimed_ap_id or cert.ap_pubkey != claimed_pubkey:
            return VerificationResult(
                False, ERR_IDENTITY_KEY_MISMATCH, ERROR_DESCRIPTIONS[ERR_IDENTITY_KEY_MISMATCH],
                ssid, bssid, (time.perf_counter() - start_time) * 1000.0, ap_id=claimed_ap_id
            )

        # 4. Проверка статуса сертификата (отзыв и срок действия TTL)
        if cert.revoked:
            return VerificationResult(
                False, ERR_CERT_REVOKED, ERROR_DESCRIPTIONS[ERR_CERT_REVOKED],
                ssid, bssid, (time.perf_counter() - start_time) * 1000.0, ap_id=cert.ap_id
            )
        if cert.is_expired():
            return VerificationResult(
                False, ERR_CERT_EXPIRED, ERROR_DESCRIPTIONS[ERR_CERT_EXPIRED],
                ssid, bssid, (time.perf_counter() - start_time) * 1000.0, ap_id=cert.ap_id
            )

        # 5. Проверка электронной подписи ECDSA (secp256k1) по ключу из блокчейн-сертификата
        challenge_transcript = (
            f"{cert.ap_id}:{ssid}:{bssid}:{client_nonce}:{ap_nonce}:{self.client_id}"
        ).encode("utf-8")
        ap_sig = resp_msg.get("ap_sig", "")
        if not ecdsa_verify(cert.ap_pubkey, challenge_transcript, ap_sig):
            return VerificationResult(
                False, ERR_SIGNATURE_MISMATCH, ERROR_DESCRIPTIONS[ERR_SIGNATURE_MISMATCH],
                ssid, bssid, (time.perf_counter() - start_time) * 1000.0, ap_id=cert.ap_id
            )

        # 6. Выработка общего сеансового ключа ECDH + SHA-256 и создание защищённого канала
        context = (client_nonce + ap_nonce).encode("utf-8")
        session_key = ecdh_derive_session_key(self.client_priv, cert.ap_pubkey, context=context)
        channel = SecureStreamChannel(session_key=session_key, is_initiator=True)

        elapsed_ms = (time.perf_counter() - start_time) * 1000.0
        return VerificationResult(
            True, CODE_OK, ERROR_DESCRIPTIONS[CODE_OK],
            ssid, bssid, elapsed_ms, session_channel=channel, ap_id=cert.ap_id
        )


class APAuthResponder:
    """Сторона точки доступа в протоколе взаимной аутентификации «вызов-ответ»."""

    def __init__(self, ap_id: str, ssid: str, bssid: str, ap_priv: int, ap_pub: str):
        self.ap_id = ap_id
        self.ssid = ssid
        self.bssid = bssid.lower()
        self.ap_priv = ap_priv
        self.ap_pub = ap_pub
        self.nonce_tracker = NonceTracker()

    def handle_hello(self, hello_msg: Dict[str, Any]) -> Dict[str, Any]:
        client_id = hello_msg["client_id"]
        client_pub = hello_msg["client_pubkey"]
        client_nonce = hello_msg["client_nonce"]
        ssid = hello_msg["target_ssid"]
        bssid = hello_msg["target_bssid"].lower()

        # Проверка, что hello адресован именно этой точке доступа
        if ssid != self.ssid or bssid != self.bssid:
            return {
                "type": "AUTH_ERROR",
                "code": ERR_IDENTITY_KEY_MISMATCH,
                "reason": "Запрошенный SSID/BSSID не соответствует данной точке доступа",
            }

        # Проверка формата client_nonce
        if not _is_valid_nonce(client_nonce):
            return {
                "type": "AUTH_ERROR",
                "code": ERR_PROTOCOL_ERROR,
                "reason": "Некорректный формат client_nonce",
            }

        # Защита от replay на стороне ТД
        if not self.nonce_tracker.check_and_record(client_nonce):
            return {
                "type": "AUTH_ERROR",
                "code": ERR_REPLAY_DETECTED,
                "reason": ERROR_DESCRIPTIONS[ERR_REPLAY_DETECTED],
            }

        # Проверка подписи клиента
        sign_payload = f"{client_id}:{ssid}:{bssid}:{client_nonce}".encode("utf-8")
        if not ecdsa_verify(client_pub, sign_payload, hello_msg.get("client_sig", "")):
            return {
                "type": "AUTH_ERROR",
                "code": ERR_SIGNATURE_MISMATCH,
                "reason": "Недействительная ЭЦП клиента",
            }

        ap_nonce = NonceTracker.generate_nonce()
        challenge_transcript = (
            f"{self.ap_id}:{self.ssid}:{self.bssid}:{client_nonce}:{ap_nonce}:{client_id}"
        ).encode("utf-8")
        ap_sig = ecdsa_sign(self.ap_priv, challenge_transcript)

        context = (client_nonce + ap_nonce).encode("utf-8")
        session_key = ecdh_derive_session_key(self.ap_priv, client_pub, context=context)
        channel = SecureStreamChannel(session_key=session_key, is_initiator=False)

        return {
            "type": "AUTH_RESPONSE",
            "ap_id": self.ap_id,
            "ssid": self.ssid,
            "bssid": self.bssid,
            "ap_pubkey": self.ap_pub,
            "ap_nonce": ap_nonce,
            "ap_sig": ap_sig,
            "_session_channel": channel,
        }