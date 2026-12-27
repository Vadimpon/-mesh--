"""
Демонстрационный сценарий работы программного средства верификации точек доступа
(без централизованного сервера мониторинга — строго по ТЗ):
1. Развёртывание эталонной mesh-сети из 5 узлов с консенсусом PoAh (3 доверенных);
2. Регистрация легитимной ТД с поручительствами доверенных узлов (>= 2 из 3);
3. Эмуляция двух ТД (легитимной и клонированной Evil Twin);
4. Штатная взаимная аутентификация клиента с легитимной ТД и передача данных;
5. Попытка подключения к клонированной ТД (ERR_SIGNATURE_MISMATCH) и блокировка;
6. Попытка replay-атаки (ERR_REPLAY_DETECTED);
7. Сканирование и классификация точек доступа.
"""

from typing import Dict

from ap_verifier.core.crypto import generate_keypair
from ap_verifier.nodes.access_point import AccessPointEmulator, create_cloned_ap
from ap_verifier.nodes.client import VerifierClient
from ap_verifier.nodes.mesh_node import MeshNode
from ap_verifier.scanner.wifi_scanner import classify_networks
from ap_verifier.utils.config import get_reference_node_keys
from ap_verifier.utils.logger import SecurityEventLogger


def run_demo() -> None:
    print("=== Демонстрационный сценарий ПС верификации точек доступа (PoAh) ===")
    logger = SecurityEventLogger("demo_security_events.jsonl")
    node_keys = get_reference_node_keys()
    pub_map = {nid: kp[1] for nid, kp in node_keys.items()}

    nodes: Dict[str, MeshNode] = {}
    legit_ap = None
    cloned_ap = None

    try:
        # 1. Запуск 5 эталонных mesh-узлов
        for nid, (priv, pub) in node_keys.items():
            node = MeshNode(nid, priv, pub, pub_map, logger=logger)
            node.start()
            nodes[nid] = node

        peers = {nid: n.address for nid, n in nodes.items()}
        for n in nodes.values():
            n.set_peers(peers)

        coordinator = nodes["mesh-node-1"]
        print(f"[1] Запущено 5 mesh-узлов. Доверенный комитет (3/5): {coordinator.blockchain.get_trusted_nodes()}")

        # 2. Регистрация легитимной ТД
        ap_priv, ap_pub = generate_keypair(b"legitimate-ap-pgu")
        legit_ap = AccessPointEmulator(
            ap_id="ap-pgu-campus-1",
            ssid="PGU-Secure-WiFi",
            bssid="02:50:47:55:00:01",
            priv_key=ap_priv,
            pub_key=ap_pub,
            mesh_peer=coordinator.address,
        )
        legit_ap.start()

        ok, reg_msg = coordinator.register_access_point(
            ssid=legit_ap.ssid,
            bssid=legit_ap.bssid,
            ap_id=legit_ap.ap_id,
            ap_pubkey=legit_ap.pub_key,
            ttl_seconds=3600,
        )
        print(f"[2] Регистрация легитимной ТД: {ok} — {reg_msg}")

        # 3. Клонированная ТД
        cloned_ap = create_cloned_ap(legit_ap, clone_bssid="02:50:47:55:00:01", use_stolen_pubkey=True)
        cloned_ap.start()
        print(f"[3] Запущены эмуляторы ТД: легитимная ({legit_ap.address}) и клонированная ({cloned_ap.address})")

        # 4. Штатная аутентификация
        client = VerifierClient("student-laptop-21PI1", pub_map, coordinator.address, logger=logger)
        res_legit = client.connect_and_verify(
            legit_ap.address[0], legit_ap.address[1], legit_ap.ssid, legit_ap.bssid
        )
        print(f"[4] Верификация легитимной ТД: success={res_legit.success}, code={res_legit.code}, время={res_legit.duration_ms:.2f} мс")
        if res_legit.success:
            sent_ok, ack = client.send_user_data(
                legit_ap.address[0], legit_ap.address[1], "Конфиденциальные данные дипломанта ПГУ"
            )
            print(f"    Передача по защищённому каналу (SHA-256 + HMAC-SHA256): ok={sent_ok}, ответ='{ack}'")

        # 5. Клонированная ТД
        res_clone = client.connect_and_verify(
            cloned_ap.address[0], cloned_ap.address[1], cloned_ap.ssid, cloned_ap.bssid
        )
        print(f"[5] Проверка клонированной ТД: success={res_clone.success}, code={res_clone.code} — {res_clone.description}")
        blocked_ok, blocked_msg = client.send_user_data(
            cloned_ap.address[0], cloned_ap.address[1], "Попытка отправки трафика в клон"
        )
        print(f"    Защита трафика: ok={blocked_ok} — {blocked_msg}")

        # 6. Replay-атака (обнаружение на стороне AP)
        reused_nonce = "0123456789abcdef0123456789abcdef"
        _ = client.connect_and_verify(
            legit_ap.address[0], legit_ap.address[1], legit_ap.ssid, legit_ap.bssid,
            record_auth_tx=False, forced_nonce=reused_nonce
        )
        res_replay = client.connect_and_verify(
            legit_ap.address[0], legit_ap.address[1], legit_ap.ssid, legit_ap.bssid,
            record_auth_tx=False, forced_nonce=reused_nonce
        )
        print(f"[6] Проверка replay-атаки: success={res_replay.success}, code={res_replay.code} — {res_replay.description}")

        # 7. Сканирование
        scanned = classify_networks(
            [
                {"ssid": "PGU-Secure-WiFi", "bssid": "02:50:47:55:00:01", "signal": "92%", "channel": "6"},
                {"ssid": "PGU-Secure-WiFi", "bssid": "de:ad:be:ef:00:02", "signal": "98%", "channel": "6"},
                {"ssid": "Unknown-Hotspot", "bssid": "aa:bb:cc:11:22:33", "signal": "64%", "channel": "11"},
            ],
            coordinator.blockchain,
        )
        print("[7] Результаты классификации Wi-Fi сетей:")
        for item in scanned:
            print(f"    - SSID={item.ssid}, BSSID={item.bssid} -> {item.verdict_ru} ({item.verdict})")

    except KeyboardInterrupt:
        print("\n[!] Демонстрация прервана пользователем")
    finally:
        if legit_ap is not None:
            legit_ap.stop()
        if cloned_ap is not None:
            cloned_ap.stop()
        for n in nodes.values():
            n.stop()
        print("=== Демонстрационный сценарий завершён ===")