"""
Криптографическое ядро программного средства верификации точек доступа.
Реализует:
- Эллиптическую кривую secp256k1 (256 бит) с быстрой арифметикой в якобианских координатах;
- ECDSA с детерминированным одноразовым параметром (nonce) по RFC 6979;
- Обмен ключами ECDH с выводом общего сеансового ключа через SHA-256;
- Потоковое шифрование (гаммирование) на основе SHA-256 с раздельными счётчиками гаммы
  для каждого направления и контролем целостности HMAC-SHA256 (схема encrypt-then-MAC);
- Генерацию 128-битных одноразовых вызовов (nonces) с защитой от replay-атак.
"""

import hashlib
import hmac
import os
import struct
import threading
from collections import OrderedDict
from functools import lru_cache
from typing import Tuple, Optional

# Параметры эллиптической кривой secp256k1
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
A = 0
B = 7
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (GX, GY)


def _modinv(a: int, m: int) -> int:
    return pow(a, -1, m)


def _jac_double(p: Tuple[int, int, int]) -> Tuple[int, int, int]:
    X1, Y1, Z1 = p
    if Y1 == 0 or Z1 == 0:
        return (0, 1, 0)
    Y1_sq = (Y1 * Y1) % P
    S = (4 * X1 * Y1_sq) % P
    M = (3 * X1 * X1) % P
    X3 = (M * M - 2 * S) % P
    Y3 = (M * (S - X3) - 8 * Y1_sq * Y1_sq) % P
    Z3 = (2 * Y1 * Z1) % P
    return (X3, Y3, Z3)


def _jac_add(p1: Tuple[int, int, int], p2: Tuple[int, int, int]) -> Tuple[int, int, int]:
    X1, Y1, Z1 = p1
    X2, Y2, Z2 = p2
    if Z1 == 0:
        return p2
    if Z2 == 0:
        return p1
    Z1_sq = (Z1 * Z1) % P
    Z2_sq = (Z2 * Z2) % P
    U1 = (X1 * Z2_sq) % P
    U2 = (X2 * Z1_sq) % P
    S1 = (Y1 * Z2 * Z2_sq) % P
    S2 = (Y2 * Z1 * Z1_sq) % P
    if U1 == U2:
        if S1 != S2:
            return (0, 1, 0)
        return _jac_double(p1)
    H = (U2 - U1) % P
    R = (S2 - S1) % P
    H_sq = (H * H) % P
    H_cu = (H * H_sq) % P
    U1_H_sq = (U1 * H_sq) % P
    X3 = (R * R - H_cu - 2 * U1_H_sq) % P
    Y3 = (R * (U1_H_sq - X3) - S1 * H_cu) % P
    Z3 = (H * Z1 * Z2) % P
    return (X3, Y3, Z3)


def _jac_to_affine(p: Tuple[int, int, int]) -> Optional[Tuple[int, int]]:
    X, Y, Z = p
    if Z == 0:
        return None
    z_inv = _modinv(Z, P)
    z_inv_sq = (z_inv * z_inv) % P
    x = (X * z_inv_sq) % P
    y = (Y * z_inv_sq * z_inv) % P
    return (x, y)


def point_add(p1: Optional[Tuple[int, int]], p2: Optional[Tuple[int, int]]) -> Optional[Tuple[int, int]]:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    return _jac_to_affine(_jac_add((p1[0], p1[1], 1), (p2[0], p2[1], 1)))


def point_mul(k: int, p: Optional[Tuple[int, int]] = G) -> Optional[Tuple[int, int]]:
    k = k % N
    if k == 0 or p is None:
        return None
    res = (0, 1, 0)
    addend = (p[0], p[1], 1)
    while k:
        if k & 1:
            res = _jac_add(res, addend)
        addend = _jac_double(addend)
        k >>= 1
    return _jac_to_affine(res)


def _shamir_mul(u1: int, p1: Tuple[int, int], u2: int, p2: Tuple[int, int]) -> Optional[Tuple[int, int]]:
    """Одновременное вычисление u1*P1 + u2*P2 (алгоритм Шамира) для ускорения проверки ECDSA."""
    j1 = (p1[0], p1[1], 1)
    j2 = (p2[0], p2[1], 1)
    j12 = _jac_add(j1, j2)
    res = (0, 1, 0)
    for bit in range(255, -1, -1):
        res = _jac_double(res)
        b1 = (u1 >> bit) & 1
        b2 = (u2 >> bit) & 1
        if b1 and b2:
            res = _jac_add(res, j12)
        elif b1:
            res = _jac_add(res, j1)
        elif b2:
            res = _jac_add(res, j2)
    return _jac_to_affine(res)


def is_on_curve(p: Optional[Tuple[int, int]]) -> bool:
    if p is None:
        return False
    x, y = p
    if not (0 <= x < P and 0 <= y < P):
        return False
    return (y * y - (x * x * x + A * x + B)) % P == 0


def generate_keypair(seed: Optional[bytes] = None) -> Tuple[int, str]:
    """Генерирует пару (priv_key: int, pub_key_hex: str сжатый 33-байтный формат)."""
    if seed is not None:
        h = hashlib.sha256(seed).digest()
        priv = (int.from_bytes(h, "big") % (N - 1)) + 1
    else:
        while True:
            priv = int.from_bytes(os.urandom(32), "big")
            if 1 <= priv < N:
                break
    pub = point_mul(priv, G)
    assert pub is not None
    return priv, encode_pubkey(pub)


def encode_pubkey(pub: Tuple[int, int]) -> str:
    prefix = b"\x02" if pub[1] % 2 == 0 else b"\x03"
    return (prefix + pub[0].to_bytes(32, "big")).hex()


@lru_cache(maxsize=256)
def decode_pubkey(pub_hex: str) -> Tuple[int, int]:
    raw = bytes.fromhex(pub_hex)
    if len(raw) == 33 and raw[0] in (2, 3):
        x = int.from_bytes(raw[1:], "big")
        alpha = (pow(x, 3, P) + B) % P
        # secp256k1: P ≡ 3 (mod 4), поэтому квадратный корень = alpha^((P+1)/4) mod P
        y = pow(alpha, (P + 1) // 4, P)
        if (y % 2 == 0) != (raw[0] == 2):
            y = P - y
        pt = (x, y)
    elif len(raw) == 65 and raw[0] == 4:
        pt = (int.from_bytes(raw[1:33], "big"), int.from_bytes(raw[33:], "big"))
    else:
        raise ValueError("Некорректный формат открытого ключа secp256k1")
    if not is_on_curve(pt):
        raise ValueError("Точка открытого ключа не принадлежит кривой secp256k1")
    return pt


def _rfc6979_nonce(priv_key: int, msg_hash: bytes) -> int:
    """Детерминированная генерация k по RFC 6979 (Section 3.2) с SHA-256."""
    x = priv_key.to_bytes(32, "big")
    h1 = msg_hash
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")
        if candidate != 0 and candidate < N:
            return candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def ecdsa_sign(priv_key: int, data: bytes) -> str:
    """Формирует детерминированную ЭЦП ECDSA (RFC 6979) -> hex (r || s, 64 байта)."""
    msg_hash = hashlib.sha256(data).digest()
    z = int.from_bytes(msg_hash, "big")
    k = _rfc6979_nonce(priv_key, msg_hash)
    pt = point_mul(k, G)
    assert pt is not None
    r = pt[0] % N
    if r == 0:
        raise RuntimeError("Нулевой параметр r в ECDSA")
    s = (_modinv(k, N) * (z + r * priv_key)) % N
    if s == 0:
        raise RuntimeError("Нулевой параметр s в ECDSA")
    if s > N // 2:
        s = N - s
    return (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex()


def ecdsa_verify(pub_key_hex: str, data: bytes, sig_hex: str) -> bool:
    """Проверяет ЭЦП ECDSA с применением алгоритма Шамира."""
    try:
        pub = decode_pubkey(pub_key_hex)
        sig_bytes = bytes.fromhex(sig_hex)
        if len(sig_bytes) != 64:
            return False
        r = int.from_bytes(sig_bytes[:32], "big")
        s = int.from_bytes(sig_bytes[32:], "big")
        if not (1 <= r < N and 1 <= s < N):
            return False
        z = int.from_bytes(hashlib.sha256(data).digest(), "big")
        w = _modinv(s, N)
        u1 = (z * w) % N
        u2 = (r * w) % N
        pt = _shamir_mul(u1, G, u2, pub)
        if pt is None:
            return False
        return (pt[0] % N) == r
    except Exception:
        return False


def ecdh_derive_session_key(priv_key: int, peer_pub_hex: str, context: bytes = b"") -> bytes:
    """Вычисляет общий 256-битный сеансовый ключ по ECDH + SHA-256."""
    peer_pt = decode_pubkey(peer_pub_hex)
    shared_pt = point_mul(priv_key, peer_pt)
    if shared_pt is None:
        raise ValueError("Вырожденный общий секрет ECDH")
    shared_x = shared_pt[0].to_bytes(32, "big")
    return hashlib.sha256(shared_x + context).digest()


class NonceTracker:
    """Генератор и трекер 128-битных одноразовых вызовов с защитой от replay-атак."""

    def __init__(self, max_size: int = 10000):
        # OrderedDict обеспечивает O(1) эвикцию самого старого элемента
        self._used: "OrderedDict[str, None]" = OrderedDict()
        self._max_size = max_size
        self._lock = threading.Lock()

    @staticmethod
    def generate_nonce() -> str:
        """Генерирует криптографически стойкий 128-битный вызов (32 hex-символа)."""
        return os.urandom(16).hex()

    def check_and_record(self, nonce_hex: str) -> bool:
        """
        Возвращает True, если nonce валиден (128 бит) и ранее не использовался,
        иначе False (replay-атака или некорректный формат).
        """
        if not isinstance(nonce_hex, str) or len(nonce_hex) != 32:
            return False
        try:
            bytes.fromhex(nonce_hex)
        except ValueError:
            return False
        with self._lock:
            if nonce_hex in self._used:
                return False
            if len(self._used) >= self._max_size:
                self._used.popitem(last=False)
            self._used[nonce_hex] = None
            return True


class SecureStreamChannel:
    """
    Защищённый канал связи на основе потокового шифрования (гаммирования)
    с использованием SHA-256, раздельными счётчиками гаммы для каждого направления
    передачи и вычислением тега целостности HMAC-SHA256 по шифртексту (encrypt-then-MAC).
    """

    def __init__(self, session_key: bytes, is_initiator: bool):
        if len(session_key) != 32:
            raise ValueError("Длина сеансового ключа должна составлять 32 байта (256 бит)")
        self._enc_key = hashlib.sha256(session_key + b":enc").digest()
        self._mac_key = hashlib.sha256(session_key + b":mac").digest()
        self._tx_dir = b"C2A" if is_initiator else b"A2C"
        self._rx_dir = b"A2C" if is_initiator else b"C2A"
        self._tx_counter = 0
        self._rx_counter = 0
        self._lock = threading.Lock()

    def _keystream(self, direction: bytes, counter: int, length: int) -> bytes:
        out = bytearray()
        block_idx = 0
        while len(out) < length:
            seed = self._enc_key + direction + struct.pack(">QQ", counter, block_idx)
            out.extend(hashlib.sha256(seed).digest())
            block_idx += 1
        return bytes(out[:length])

    def encrypt(self, plaintext: bytes) -> dict:
        """Шифрует данные (CTR-гамма SHA-256) и формирует HMAC-SHA256 по шифртексту."""
        with self._lock:
            seq = self._tx_counter
            self._tx_counter += 1
            gamma = self._keystream(self._tx_dir, seq, len(plaintext))
            ciphertext = bytes(a ^ b for a, b in zip(plaintext, gamma))
            header = self._tx_dir + struct.pack(">Q", seq)
            mac = hmac.new(self._mac_key, header + ciphertext, hashlib.sha256).hexdigest()
            return {
                "seq": seq,
                "ciphertext": ciphertext.hex(),
                "mac": mac,
            }

    def decrypt(self, packet: dict) -> bytes:
        """Проверяет HMAC-SHA256 (encrypt-then-MAC) и расшифровывает данные."""
        with self._lock:
            seq = int(packet["seq"])
            if seq != self._rx_counter:
                raise ValueError(f"Нарушение счётчика гаммы: ожидался {self._rx_counter}, получен {seq}")
            ciphertext = bytes.fromhex(packet["ciphertext"])
            received_mac = packet["mac"]
            header = self._rx_dir + struct.pack(">Q", seq)
            expected_mac = hmac.new(self._mac_key, header + ciphertext, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(received_mac, expected_mac):
                raise ValueError("Ошибка проверки целостности HMAC-SHA256 (повреждение или подмена пакета)")
            gamma = self._keystream(self._rx_dir, seq, len(ciphertext))
            self._rx_counter += 1
            return bytes(a ^ b for a, b in zip(ciphertext, gamma))