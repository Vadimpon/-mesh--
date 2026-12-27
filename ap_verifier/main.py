"""
Интерфейс командной строки (CLI) программного средства верификации точек доступа
на основе блокчейн-реестра сертификатов (PoAh).

Режимы работы (строго по ТЗ):
- selftest : внутренняя самопроверка криптографии, блокчейна и протокола;
- demo     : демонстрационный сценарий с легитимной и клонированной ТД;
- node     : запуск отдельного mesh-узла сети;
- ap       : запуск эмулятора точки доступа (легитимной или клонированной);
- client   : клиентское приложение верификации точки доступа;
- scan     : сканирование Wi-Fi сетей средствами ОС и сверка с блокчейн-реестром.

Централизованный сервер мониторинга отсутствует (требование ТЗ).
"""

import argparse
import sys
import time

from ap_verifier.demo import run_demo
from ap_verifier.core.crypto import generate_keypair
from ap_verifier.nodes.access_point import AccessPointEmulator, create_cloned_ap
from ap_verifier.nodes.client import VerifierClient
from ap_verifier.nodes.mesh_node import MeshNode
from ap_verifier.scanner.wifi_scanner import scan_os_wifi_networks, classify_networks
from ap_verifier.self_test import run_self_test
from ap_verifier.utils.config import get_reference_node_keys
from ap_verifier.utils.logger import SecurityEventLogger


def _print_utf8(text: str) -> None:
    """
    Пишет текст в stdout байтами UTF-8, минуя кодировку консоли.
    Это единственный надёжный способ вывести кириллицу на русской Windows,
    где print() может кодировать в CP1251/CP866, а консоль читать как UTF-8
    (или наоборот) — что даёт «двойное перекодирование» вида Р‘РµР·.
    """
    data = (text + "\n").encode("utf-8")
    try:
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
    except AttributeError:
        # stdout не имеет .buffer (например, перенаправлен) — откатываемся на print
        print(text)


def cmd_selftest(_args) -> int:
    ok, lines = run_self_test()
    for line in lines:
        _print_utf8(line)
    _print_utf8("\nИТОГ САМОПРОВЕРКИ: " + ("УСПЕШНО" if ok else "ОБНАРУЖЕНЫ ОШИБКИ"))
    return 0 if ok else 1


def cmd_demo(_args) -> int:
    try:
        run_demo()
    except KeyboardInterrupt:
        _print_utf8("\nДемонстрация прервана пользователем")
    return 0


def cmd_node(args) -> int:
    node_keys = get_reference_node_keys()
    pub_map = {nid: kp[1] for nid, kp in node_keys.items()}
    if args.node_id not in node_keys:
        _print_utf8(f"Неизвестный ID эталонного узла: {args.node_id}. Доступны: {list(node_keys.keys())}")
        return 1
    priv, pub = node_keys[args.node_id]
    logger = SecurityEventLogger(f"{args.node_id}_events.jsonl")
    node = MeshNode(args.node_id, priv, pub, pub_map, host=args.host, port=args.port, logger=logger)
    node.start()
    _print_utf8(f"Mesh-узел {args.node_id} запущен на {node.address[0]}:{node.address[1]}")
    _print_utf8("Нажмите Ctrl+C для остановки...")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        _print_utf8(f"\nОстановка узла {args.node_id}...")
    finally:
        node.stop()
    return 0


def cmd_ap(args) -> int:
    """Запуск эмулятора точки доступа (легитимной или клонированной)."""
    logger = SecurityEventLogger("ap_events.jsonl")
    mesh_peer = (args.mesh_host, args.mesh_port) if args.mesh_port else None

    if args.clone_of:
        # Клонированная ТД (Evil Twin): тот же SSID/BSSID и (опционально) открытый ключ
        # сертификата, но поддельный закрытый ключ. create_cloned_ap генерирует rogue-ключ.
        base_ap = AccessPointEmulator(
            ap_id=args.ap_id,
            ssid=args.ssid,
            bssid=args.bssid,
            priv_key=0,
            pub_key=args.ap_pubkey or "",
            mesh_peer=mesh_peer,
            host=args.host,
            port=0,
            is_clone=True,
        )
        ap = create_cloned_ap(
            base_ap,
            clone_bssid=args.bssid,
            use_stolen_pubkey=True,
            host=args.host,
            port=args.port if args.port > 0 else 0,
        )
    else:
        if args.ap_privkey and args.ap_pubkey:
            priv, pub = int(args.ap_privkey, 16), args.ap_pubkey
        else:
            priv, pub = generate_keypair()
            _print_utf8("[!] Сгенерированы новые ключи ТД. Для штатной работы зарегистрируйте")
            _print_utf8(f"    сертификат в реестре с открытым ключом: {pub}")
        ap = AccessPointEmulator(
            ap_id=args.ap_id,
            ssid=args.ssid,
            bssid=args.bssid,
            priv_key=priv,
            pub_key=pub,
            mesh_peer=mesh_peer,
            host=args.host,
            port=args.port,
            is_clone=False,
        )

    ap.start()
    logger.log_event(
        "AP", "INFO", "AP_STARTED",
        f"Эмулятор ТД запущен: SSID={ap.ssid}, BSSID={ap.bssid}, clone={ap.is_clone}",
        {"ap_id": ap.ap_id, "ssid": ap.ssid, "bssid": ap.bssid, "is_clone": ap.is_clone,
         "host": ap.address[0], "port": ap.address[1]},
    )
    _print_utf8(f"Эмулятор точки доступа запущен: SSID={ap.ssid}, BSSID={ap.bssid}, "
                f"addr={ap.address[0]}:{ap.address[1]}, clone={ap.is_clone}")
    _print_utf8("Нажмите Ctrl+C для остановки...")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        _print_utf8("\nОстановка эмулятора ТД...")
    finally:
        ap.stop()
        logger.log_event(
            "AP", "INFO", "AP_STOPPED",
            f"Эмулятор ТД остановлен: {ap.ssid} / {ap.bssid}",
            {"ap_id": ap.ap_id, "ssid": ap.ssid, "bssid": ap.bssid},
        )
    return 0


def cmd_client(args) -> int:
    node_keys = get_reference_node_keys()
    pub_map = {nid: kp[1] for nid, kp in node_keys.items()}
    logger = SecurityEventLogger("client_events.jsonl")
    client = VerifierClient(
        client_id=args.client_id,
        initial_node_pubkeys=pub_map,
        mesh_peer=(args.mesh_host, args.mesh_port),
        logger=logger,
    )
    res = client.connect_and_verify(args.ap_host, args.ap_port, args.ssid, args.bssid)
    _print_utf8(f"Результат верификации: success={res.success}, code={res.code}, время={res.duration_ms:.2f} мс")
    _print_utf8(f"Описание: {res.description}")
    if res.success and args.message:
        ok, reply = client.send_user_data(args.ap_host, args.ap_port, args.message)
        _print_utf8(f"Обмен данными: ok={ok}, ответ={reply}")
    return 0 if res.success else 2


def cmd_scan(args) -> int:
    node_keys = get_reference_node_keys()
    pub_map = {nid: kp[1] for nid, kp in node_keys.items()}
    client = VerifierClient("scanner-cli", pub_map, (args.mesh_host, args.mesh_port))
    if args.mesh_port > 0:
        try:
            client.sync_registry()
        except Exception as exc:
            _print_utf8(f"Предупреждение: не удалось синхронизировать реестр с mesh-узлом ({exc})")

    raw_nets = scan_os_wifi_networks()
    if not raw_nets:
        _print_utf8("Системный сканер не вернул активных Wi-Fi сетей (или Wi-Fi адаптер отключён).")
        return 0
    classified = classify_networks(raw_nets, client.blockchain)
    # Каждая строка — отдельным вызовом _print_utf8 (байты UTF-8 напрямую в stdout)
    for net in classified:
        _print_utf8(f"SSID: {net.ssid:<24} | BSSID: {net.bssid} | Сигнал: {net.signal:<6} | Вердикт: {net.verdict_ru}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ap_verifier",
        description="Программное средство верификации точек доступа на основе блокчейн-реестра сертификатов (PoAh)",
    )
    sub = parser.add_subparsers(dest="mode", required=True, help="Режим работы")

    p_self = sub.add_parser("selftest", help="Режим внутренней самопроверки")
    p_self.set_defaults(func=cmd_selftest)

    p_demo = sub.add_parser("demo", help="Демонстрационный сценарий (легитимная и клонированная ТД)")
    p_demo.set_defaults(func=cmd_demo)

    p_node = sub.add_parser("node", help="Запуск отдельного узла mesh-сети")
    p_node.add_argument("--node-id", default="mesh-node-1")
    p_node.add_argument("--host", default="127.0.0.1")
    p_node.add_argument("--port", type=int, default=9001)
    p_node.set_defaults(func=cmd_node)

    p_ap = sub.add_parser("ap", help="Запуск эмулятора точки доступа (легитимной/клонированной)")
    p_ap.add_argument("--ap-id", default="ap-pgu-campus-1")
    p_ap.add_argument("--ssid", required=True)
    p_ap.add_argument("--bssid", required=True)
    p_ap.add_argument("--ap-pubkey", default=None, help="Открытый ключ ТД (hex) из сертификата")
    p_ap.add_argument("--ap-privkey", default=None, help="Закрытый ключ ТД (hex); только для легитимной ТД")
    p_ap.add_argument("--clone-of", action="store_true", help="Запустить клонированную ТД (Evil Twin)")
    p_ap.add_argument("--mesh-host", default="127.0.0.1")
    p_ap.add_argument("--mesh-port", type=int, default=0)
    p_ap.add_argument("--host", default="127.0.0.1")
    p_ap.add_argument("--port", type=int, default=0)
    p_ap.set_defaults(func=cmd_ap)

    p_cli = sub.add_parser("client", help="Клиентское приложение верификации точки доступа")
    p_cli.add_argument("--client-id", default="client-win11")
    p_cli.add_argument("--mesh-host", default="127.0.0.1")
    p_cli.add_argument("--mesh-port", type=int, required=True)
    p_cli.add_argument("--ap-host", default="127.0.0.1")
    p_cli.add_argument("--ap-port", type=int, required=True)
    p_cli.add_argument("--ssid", required=True)
    p_cli.add_argument("--bssid", required=True)
    p_cli.add_argument("--message", default="Hello Secure AP")
    p_cli.set_defaults(func=cmd_client)

    p_scan = sub.add_parser("scan", help="Сканирование Wi-Fi сетей средствами ОС и сверка с реестром")
    p_scan.add_argument("--mesh-host", default="127.0.0.1")
    p_scan.add_argument("--mesh-port", type=int, default=0)
    p_scan.set_defaults(func=cmd_scan)

    return parser


def main() -> int:
    # На случай перенаправления stdout в файл — включаем UTF-8.
    # Основной вывод идёт через _print_utf8 (sys.stdout.buffer), это подстраховка.
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())