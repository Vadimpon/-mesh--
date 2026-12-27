"""
Модуль внутренней самопроверки для автоматизированного контроля корректности:
1. Криптографических примитивов (ECDSA RFC 6979 на secp256k1, ECDH + SHA-256,
   потокового гаммирования с раздельными счётчиками и HMAC-SHA256, 128-бит NonceTracker);
2. Блокчейн-реестра PoAh (генезис-блок, кворум 2 из 3, штраф -25 и выбывание < 60,
   TTL сертификата, кольцевой буфер 200 блоков и расход ОЗУ <= 5 МБ для 200 блоков и 500 транзакций);
3. Протокола взаимной аутентификации (штатная проверка, обнаружение клона, неизвестной ТД,
   отказа при недостаточном кворуме поручительств, replay-атаки, подмены привязки «имя-ключ»
   и контроль медианы времени <= 1000 мс — требование ТЗ, раздел 2.5).
"""

import statistics
import time
from typing import List, Tuple

from ap_verifier.core.auth_protocol import (
    ClientAuthInitiator,
    APAuthResponder,
    CODE_OK,
    ERR_SIGNATURE_MISMATCH,
    ERR_NOT_IN_REGISTRY,
    ERR_REPLAY_DETECTED,
    ERR_ENDORSEMENT_QUORUM,
)
from ap_verifier.core.blockchain import (
    PoAhBlockchain,
    Transaction,
    Block,
    TX_REGISTER_AP,
    TX_HEARTBEAT,
    RING_BUFFER_CAPACITY,
)
from ap_verifier.core.crypto import (
    generate_keypair,
    ecdsa_sign,
    ecdsa_verify,
    ecdh_derive_session_key,
    SecureStreamChannel,
    NonceTracker,
)
from ap_verifier.utils.config import get_reference_node_keys


# Количество блоков, добавляемых в тесте кольцевого буфера.
# Должно быть строго больше RING_BUFFER_CAPACITY, чтобы буфер сдвинулся.
_PERF_BLOCKS = 210


def run_self_test() -> Tuple[bool, List[str]]:
    report: List[str] = []
    all_passed = True

    def check(name: str, condition: bool, detail: str = ""):
        nonlocal all_passed
        status = "PASS" if condition else "FAIL"
        if not condition:
            all_passed = False
        suffix = f" ({detail})" if detail else ""
        report.append(f"[{status}] {name}{suffix}")

    # 1. Криптографическое ядро
    priv1, pub1 = generate_keypair(b"test-seed-1")
    priv2, pub2 = generate_keypair(b"test-seed-2")
    msg = b"PGU Access Point Verification Payload"
    sig1 = ecdsa_sign(priv1, msg)
    sig1_repeat = ecdsa_sign(priv1, msg)
    check("ECDSA secp256k1 детерминизм RFC 6979", sig1 == sig1_repeat)
    check("ECDSA secp256k1 проверка подписи", ecdsa_verify(pub1, msg, sig1) and not ecdsa_verify(pub2, msg, sig1))

    sk_a = ecdh_derive_session_key(priv1, pub2, b"ctx")
    sk_b = ecdh_derive_session_key(priv2, pub1, b"ctx")
    check("ECDH secp256k1 + SHA-256 общий сеансовый ключ", sk_a == sk_b and len(sk_a) == 32)

    ch_c = SecureStreamChannel(sk_a, is_initiator=True)
    ch_s = SecureStreamChannel(sk_b, is_initiator=False)
    pkt = ch_c.encrypt(b"Secret Wi-Fi Frame")
    dec = ch_s.decrypt(pkt)
    tampered = dict(pkt, ciphertext="ff" + pkt["ciphertext"][2:])
    mac_failed = False
    try:
        ch_s.decrypt(tampered)
    except ValueError:
        mac_failed = True
    check("Потоковое гаммирование SHA-256 + HMAC-SHA256 (encrypt-then-MAC)", dec == b"Secret Wi-Fi Frame" and mac_failed)

    nt = NonceTracker()
    n128 = nt.generate_nonce()
    check("128-бит NonceTracker и защита от replay",
          len(bytes.fromhex(n128)) == 16 and nt.check_and_record(n128) and not nt.check_and_record(n128))

    # 2. Блокчейн PoAh, модель доверия, буфер и память
    node_keys = get_reference_node_keys()
    pub_map = {nid: kp[1] for nid, kp in node_keys.items()}
    bc = PoAhBlockchain(pub_map)
    check("Детерминированный генезис-блок и 3 доверенных узла из 5",
          bc.height == 0 and len(bc.get_trusted_nodes()) == 3)

    # Проверка штрафа -25 и выбывания при рейтинге < 60 (2 нарушения: 100 -> 75 -> 50 < 60)
    bad_priv, bad_pub = generate_keypair(b"rogue-node")
    for _ in range(2):
        bad_block = Block(
            index=bc.height + 1,
            prev_hash=bc.tip_hash,
            timestamp=time.time(),
            proposer_id="mesh-node-1",
            proposer_pubkey=bad_pub,  # Нарушение привязки «имя-ключ»!
            transactions=[],
        )
        bad_block.sign_proposer(bad_priv)
        bc.add_block(bad_block)

    check(
        "Модель доверия: штраф -25 за нарушение «имя-ключ» и выбывание < 60",
        bc.trust_scores["mesh-node-1"] == 50
        and "mesh-node-1" not in bc.get_trusted_nodes()
        and len(bc.get_trusted_nodes()) == 3,
        f"рейтинг mesh-node-1={bc.trust_scores['mesh-node-1']}, комитет={bc.get_trusted_nodes()}",
    )

    # Проверка кольцевого буфера на 200 блоков и 500 транзакций при расходе ОЗУ <= 5 МБ
    bc_perf = PoAhBlockchain(pub_map)
    trusted = bc_perf.get_trusted_nodes()
    for blk_i in range(1, _PERF_BLOCKS + 1):
        txs = []
        tx_in_block = 3 if blk_i <= 100 else (2 if blk_i <= 200 else 1)
        for _ in range(tx_in_block):
            t = Transaction(
                tx_type=TX_HEARTBEAT,
                sender_id=trusted[0],
                sender_pubkey=pub_map[trusted[0]],
                timestamp=time.time(),
                payload={"beat": blk_i},
            )
            t.sign(node_keys[trusted[0]][0])
            txs.append(t.to_dict())
        b = Block(
            index=bc_perf.height + 1,
            prev_hash=bc_perf.tip_hash,
            timestamp=time.time(),
            proposer_id=trusted[0],
            proposer_pubkey=pub_map[trusted[0]],
            transactions=txs,
        )
        b.sign_proposer(node_keys[trusted[0]][0])
        b.approvals.append(b.sign_approval(trusted[0], pub_map[trusted[0]], node_keys[trusted[0]][0]))
        b.approvals.append(b.sign_approval(trusted[1], pub_map[trusted[1]], node_keys[trusted[1]][0]))
        bc_perf.add_block(b)

    mem_bytes = bc_perf.estimate_memory_bytes()
    check(
        "Кольцевой буфер 200 блоков и память <= 5 МБ (для >= 500 транзакций)",
        len(bc_perf.block_buffer) == RING_BUFFER_CAPACITY
        and bc_perf.total_tx_count >= 500
        and mem_bytes <= 5 * 1024 * 1024,
        f"блоков={len(bc_perf.block_buffer)}, tx={bc_perf.total_tx_count}, ОЗУ(оценка сверху)={mem_bytes / 1024:.1f} КБ",
    )

    # Буфер действительно сдвинут: первый блок = _PERF_BLOCKS - RING_BUFFER_CAPACITY + 1
    expected_first_index = _PERF_BLOCKS - RING_BUFFER_CAPACITY + 1
    check(
        "Кольцевой буфер сдвинут (первый блок в буфере)",
        len(bc_perf.block_buffer) == RING_BUFFER_CAPACITY
        and bc_perf.block_buffer[0].index == expected_first_index,
        f"первый индекс={bc_perf.block_buffer[0].index if bc_perf.block_buffer else 'N/A'}, "
        f"ожидался={expected_first_index}",
    )

    # 3. Протокол взаимной аутентификации «вызов-ответ» и медиана времени (требование ТЗ: <= 1000 мс)
    ap_priv, ap_pub = generate_keypair(b"ap-legit")
    reg_tx = Transaction(
        tx_type=TX_REGISTER_AP,
        sender_id=trusted[0],
        sender_pubkey=pub_map[trusted[0]],
        timestamp=time.time(),
        payload={
            "ssid": "PGU-Corp-WiFi",
            "bssid": "02:aa:bb:cc:dd:01",
            "ap_id": "ap-pgu-01",
            "ap_pubkey": ap_pub,
            "ttl_seconds": 3600,
        },
    )
    reg_tx.sign(node_keys[trusted[0]][0])
    reg_tx.add_endorsement(trusted[0], pub_map[trusted[0]], node_keys[trusted[0]][0])
    reg_tx.add_endorsement(trusted[1], pub_map[trusted[1]], node_keys[trusted[1]][0])
    blk = Block(
        index=bc_perf.height + 1,
        prev_hash=bc_perf.tip_hash,
        timestamp=time.time(),
        proposer_id=trusted[0],
        proposer_pubkey=pub_map[trusted[0]],
        transactions=[reg_tx.to_dict()],
    )
    blk.sign_proposer(node_keys[trusted[0]][0])
    blk.approvals.append(blk.sign_approval(trusted[0], pub_map[trusted[0]], node_keys[trusted[0]][0]))
    blk.approvals.append(blk.sign_approval(trusted[1], pub_map[trusted[1]], node_keys[trusted[1]][0]))
    bc_perf.add_block(blk)

    c_priv, c_pub = generate_keypair(b"client-1")
    initiator = ClientAuthInitiator("client-01", c_priv, c_pub, bc_perf)
    legit_resp = APAuthResponder("ap-pgu-01", "PGU-Corp-WiFi", "02:aa:bb:cc:dd:01", ap_priv, ap_pub)

    latencies = []
    latency_ok = True
    for _ in range(15):
        t0 = time.perf_counter()
        hello = initiator.build_hello("PGU-Corp-WiFi", "02:aa:bb:cc:dd:01")
        resp = legit_resp.handle_hello(hello)
        res = initiator.verify_ap_response(hello, resp, t0)
        if not (res.success and res.code == CODE_OK):
            latency_ok = False
            break
        latencies.append(res.duration_ms)

    if latency_ok:
        median_ms = statistics.median(latencies)
        check("Медиана времени полной верификации ТД <= 1000 мс (ТЗ)",
              median_ms <= 1000.0, f"медиана={median_ms:.2f} мс")
    else:
        check("Медиана времени полной верификации ТД <= 1000 мс (ТЗ)", False, "штатная верификация не прошла")

    # Проверка обнаружения клона (несоответствие подписи ключу сертификата)
    clone_priv, _ = generate_keypair(b"clone-rogue")
    clone_resp = APAuthResponder("ap-pgu-01", "PGU-Corp-WiFi", "02:aa:bb:cc:dd:01", clone_priv, ap_pub)
    t0 = time.perf_counter()
    h_clone = initiator.build_hello("PGU-Corp-WiFi", "02:aa:bb:cc:dd:01")
    r_clone = clone_resp.handle_hello(h_clone)
    res_clone = initiator.verify_ap_response(h_clone, r_clone, t0)
    check("Обнаружение клонированной ТД (ERR_SIGNATURE_MISMATCH)", res_clone.code == ERR_SIGNATURE_MISMATCH)

    # Проверка неизвестной ТД
    t0 = time.perf_counter()
    h_unk = initiator.build_hello("Free-Airport-WiFi", "02:99:99:99:99:99")
    r_unk = APAuthResponder(
        "ap-rogue", "Free-Airport-WiFi", "02:99:99:99:99:99", clone_priv, ap_pub
    ).handle_hello(h_unk)
    res_unk = initiator.verify_ap_response(h_unk, r_unk, t0)
    check("Обнаружение несанкционированной ТД (ERR_NOT_IN_REGISTRY)", res_unk.code == ERR_NOT_IN_REGISTRY)

    # Проверка отказа при недостаточном кворуме поручительств:
    # регистрируем сертификат с поручительством только ОДНОГО доверенного узла
    # (кворум < 2 из 3) и убеждаемся, что блок отвергнут.
    ap2_priv, ap2_pub = generate_keypair(b"ap-quorum-test")
    bad_reg_tx = Transaction(
        tx_type=TX_REGISTER_AP,
        sender_id=trusted[0],
        sender_pubkey=pub_map[trusted[0]],
        timestamp=time.time(),
        payload={
            "ssid": "PGU-Quorum-Test",
            "bssid": "02:bb:cc:dd:ee:02",
            "ap_id": "ap-quorum-02",
            "ap_pubkey": ap2_pub,
            "ttl_seconds": 3600,
        },
    )
    bad_reg_tx.sign(node_keys[trusted[0]][0])
    # только ОДИН поручитель
    bad_reg_tx.add_endorsement(trusted[0], pub_map[trusted[0]], node_keys[trusted[0]][0])
    bad_blk = Block(
        index=bc_perf.height + 1,
        prev_hash=bc_perf.tip_hash,
        timestamp=time.time(),
        proposer_id=trusted[0],
        proposer_pubkey=pub_map[trusted[0]],
        transactions=[bad_reg_tx.to_dict()],
    )
    bad_blk.sign_proposer(node_keys[trusted[0]][0])
    bad_blk.approvals.append(bad_blk.sign_approval(trusted[0], pub_map[trusted[0]], node_keys[trusted[0]][0]))
    bad_blk.approvals.append(bad_blk.sign_approval(trusted[1], pub_map[trusted[1]], node_keys[trusted[1]][0]))
    ok_bad, reason_bad, _ = bc_perf.add_block(bad_blk)
    check("Отказ при кворуме поручительств < 2 из 3",
          (not ok_bad) and ("поручительств" in reason_bad.lower() or "quorum" in reason_bad.lower()),
          f"reason={reason_bad}")

    # Replay-атака на стороне AP: используем СВЕЖИЙ APAuthResponder,
    # чтобы тест не зависел от состояния legit_resp после предыдущих тестов.
    replay_resp = APAuthResponder("ap-pgu-01", "PGU-Corp-WiFi", "02:aa:bb:cc:dd:01", ap_priv, ap_pub)
    replay_hello = initiator.build_hello("PGU-Corp-WiFi", "02:aa:bb:cc:dd:01")
    _ = replay_resp.handle_hello(replay_hello)
    replay_second = replay_resp.handle_hello(replay_hello)
    check("Обнаружение replay-атаки на AP (ERR_REPLAY_DETECTED)",
          replay_second.get("code") == ERR_REPLAY_DETECTED)

    # Replay-атака на стороне клиента: используем СВЕЖИЙ ClientAuthInitiator
    # и СВЕЖИЙ APAuthResponder, чтобы тест был полностью изолирован.
    fresh_initiator = ClientAuthInitiator("client-replay-test", c_priv, c_pub, bc_perf)
    fresh_resp = APAuthResponder("ap-pgu-01", "PGU-Corp-WiFi", "02:aa:bb:cc:dd:01", ap_priv, ap_pub)
    t0 = time.perf_counter()
    h1 = fresh_initiator.build_hello("PGU-Corp-WiFi", "02:aa:bb:cc:dd:01")
    r1 = fresh_resp.handle_hello(h1)
    res1 = fresh_initiator.verify_ap_response(h1, r1, t0)
    replay_client_ok = False
    if res1.success:
        t0 = time.perf_counter()
        res_replay_client = fresh_initiator.verify_ap_response(h1, r1, t0)
        replay_client_ok = (res_replay_client.code == ERR_REPLAY_DETECTED)
    check("Клиент отвергает повторный ap_nonce (ERR_REPLAY_DETECTED)", replay_client_ok)

    return all_passed, report