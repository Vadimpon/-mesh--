"""
Программный модуль эмулируемой точки доступа (Access Point).
Поддерживает работу как легитимной ТД, так и клонированной/несанкционированной ТД
для экспериментальной проверки обнаружения атак.
"""

import time
from typing import Dict, Any, Tuple, Optional

from ap_verifier.core.auth_protocol import APAuthResponder
from ap_verifier.core.crypto import SecureStreamChannel, generate_keypair
from ap_verifier.network.tcp_transport import JSONTCPNodeServer


class AccessPointEmulator:
    def __init__(
        self,
        ap_id: str,
        ssid: str,
        bssid: str,
        priv_key: int,
        pub_key: str,
        mesh_peer: Optional[Tuple[str, int]] = None,
        host: str = "127.0.0.1",
        port: int = 0,
        is_clone: bool = False,
        channel_ttl_seconds: float = 3600.0,
    ):
        self.ap_id = ap_id
        self.ssid = ssid
        self.bssid = bssid.lower()
        self.priv_key = priv_key
        self.pub_key = pub_key
        self.mesh_peer = mesh_peer
        self.is_clone = is_clone
        self.responder = APAuthResponder(ap_id, ssid, self.bssid, priv_key, pub_key)
        self.active_channels: Dict[str, SecureStreamChannel] = {}
        self._channel_created_at: Dict[str, float] = {}
        self._channel_ttl = float(channel_ttl_seconds)
        self.received_payloads: list = []
        self.server = JSONTCPNodeServer(host, port, self._handle_message)

    @property
    def address(self) -> Tuple[str, int]:
        return (self.server.host, self.server.port)

    def start(self) -> None:
        self.server.start()

    def stop(self) -> None:
        self.server.stop()

    def beacon_info(self) -> Dict[str, Any]:
        return {
            "ap_id": self.ap_id,
            "ssid": self.ssid,
            "bssid": self.bssid,
            "host": self.server.host,
            "port": self.server.port,
        }

    def _get_channel(self, client_id: str) -> Optional[SecureStreamChannel]:
        """Возвращает активный сеансовый канал клиента с учётом TTL (защита от утечки памяти)."""
        ch = self.active_channels.get(client_id)
        if ch is None:
            return None
        created = self._channel_created_at.get(client_id, 0.0)
        if time.time() - created > self._channel_ttl:
            self.active_channels.pop(client_id, None)
            self._channel_created_at.pop(client_id, None)
            return None
        return ch

    def _store_channel(self, client_id: str, channel: SecureStreamChannel) -> None:
        self.active_channels[client_id] = channel
        self._channel_created_at[client_id] = time.time()

    def _handle_message(self, msg: Dict[str, Any], addr: tuple) -> Dict[str, Any]:
        mtype = msg.get("type", "")

        if mtype == "BEACON":
            return {"type": "BEACON_INFO", **self.beacon_info()}

        if mtype == "AUTH_HELLO":
            resp = self.responder.handle_hello(msg)
            if resp.get("type") == "AUTH_RESPONSE":
                # Извлекаем объект канала до сериализации в JSON
                channel = resp.pop("_session_channel", None)
                if channel is not None:
                    self._store_channel(msg.get("client_id", ""), channel)
            return resp

        if mtype == "SECURE_DATA":
            client_id = msg.get("client_id", "")
            channel = self._get_channel(client_id)
            if channel is None:
                return {"type": "DATA_REJECTED", "reason": "Сеанс не аутентифицирован или истёк"}
            try:
                plaintext = channel.decrypt(msg["packet"])
                text = plaintext.decode("utf-8", errors="replace")
                self.received_payloads.append((client_id, text))
                ack_pkt = channel.encrypt(f"ACK:{text}".encode("utf-8"))
                return {"type": "SECURE_ACK", "packet": ack_pkt}
            except Exception as exc:
                return {"type": "DATA_REJECTED", "reason": str(exc)}

        return {"type": "ERROR", "reason": f"Неподдерживаемый запрос ТД: {mtype}"}


def create_cloned_ap(
    legitimate_ap: AccessPointEmulator,
    clone_bssid: Optional[str] = None,
    use_stolen_pubkey: bool = True,
    host: Optional[str] = None,
    port: Optional[int] = None,
) -> AccessPointEmulator:
    """
    Создаёт клонированную точку доступа (Evil Twin):
    - Использует то же имя сети (SSID) и опционально тот же BSSID и открытый ключ сертификата,
      но владеет другим (поддельным) закрытым ключом.
    - host по умолчанию берётся из legitimate_ap; port по умолчанию 0 (случайный свободный),
      чтобы не конфликтовать с портом легитимной ТД.
    """
    rogue_priv, rogue_pub = generate_keypair()
    advertised_pub = legitimate_ap.pub_key if use_stolen_pubkey else rogue_pub
    return AccessPointEmulator(
        ap_id=legitimate_ap.ap_id,
        ssid=legitimate_ap.ssid,
        bssid=clone_bssid or legitimate_ap.bssid,
        priv_key=rogue_priv,
        pub_key=advertised_pub,
        mesh_peer=legitimate_ap.mesh_peer,
        host=host if host is not None else legitimate_ap.server.host,
        port=port if port is not None else 0,
        is_clone=True,
    )