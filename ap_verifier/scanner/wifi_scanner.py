"""
Модуль сканирования и обнаружения беспроводных Wi-Fi-сетей средствами ОС
(Windows: netsh wlan show networks mode=bssid, Linux: nmcli/iwlist, с резервной эмуляцией)
и сопоставления найденных SSID/BSSID с записями блокчейн-реестра.

Особенность Windows 11: netsh отдаёт вывод в UTF-8 (на старых локалях — cp866/cp1251).
Поэтому декодируем вывод автоматически (_decode_netsh), а не фиксированной кодировкой.
"""

import platform
import re
import subprocess
import time
from dataclasses import dataclass, asdict
from typing import List, Dict, Any, Optional

from ap_verifier.core.blockchain import PoAhBlockchain

VERDICT_TRUSTED = "TRUSTED"              # Доверенная
VERDICT_REVOKED = "REVOKED"              # Отозванная
VERDICT_EXPIRED = "EXPIRED"              # С истёкшим сертификатом
VERDICT_UNKNOWN = "UNKNOWN"              # Неизвестная (несанкционированная)
VERDICT_CLONE_SUSPECT = "CLONE_SUSPECT"  # Подозрение на клон (совпадает SSID, чужой BSSID)

VERDICT_LABELS_RU = {
    VERDICT_TRUSTED: "Доверенная",
    VERDICT_REVOKED: "Отозванная",
    VERDICT_EXPIRED: "С истёкшим сертификатом",
    VERDICT_UNKNOWN: "Неизвестная",
    VERDICT_CLONE_SUSPECT: "Клонированная / несанкционированная (подмена BSSID)",
}


@dataclass
class ScannedNetwork:
    ssid: str
    bssid: str
    signal: str
    channel: str
    verdict: str
    verdict_ru: str
    ap_id: Optional[str] = None
    expires_at: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _decode_netsh(raw: bytes) -> str:
    """
    netsh на Windows 11 отдаёт вывод в UTF-8; на старых локалях — cp866/cp1251.
    Пробуем utf-8, затем cp866, затем cp1251; выбираем вариант с максимумом
    кириллицы и без replacement-символов (U+FFFD).
    """
    candidates = []
    for enc in ("utf-8", "cp866", "cp1251"):
        try:
            text = raw.decode(enc)
        except UnicodeDecodeError:
            continue
        cyr = sum(1 for ch in text if "А" <= ch <= "я" or ch in "ёЁ")
        bad = text.count("\ufffd")
        candidates.append((bad, -cyr, enc, text))
    if not candidates:
        return raw.decode("utf-8", errors="replace")
    candidates.sort(key=lambda t: (t[0], t[1]))
    return candidates[0][3]


def parse_netsh_output(output: str) -> List[Dict[str, str]]:
    """
    Парсит вывод команды `netsh wlan show networks mode=bssid`.
    Поддерживает английскую и русскую локали («SSID»/«Имя SSID»,
    «Signal»/«Сигнал», «Channel»/«Канал»).
    Устойчив к лишним пробелам/табам вокруг двоеточия и к полям,
    которые могут называться иначе (используется .search(), а не .match()).
    """
    networks = []
    current_ssid = ""
    current_bssid = ""
    current_signal = "N/A"
    current_channel = "N/A"

    ssid_re = re.compile(r"^(?:SSID|Имя\s+SSID)\s+\d+\s*:\s*(.*)$", re.IGNORECASE)
    bssid_re = re.compile(r"^BSSID\s+\d+\s*:\s*([0-9a-fA-F:]{17})\s*$", re.IGNORECASE)
    sig_re = re.compile(r"(?:signal|сигнал)\s*:\s*(.+)$", re.IGNORECASE)
    ch_re = re.compile(r"(?:channel|канал)\s*:\s*(.+)$", re.IGNORECASE)

    def _flush():
        nonlocal current_bssid, current_signal, current_channel
        if current_bssid:
            networks.append({
                "ssid": current_ssid,
                "bssid": current_bssid.lower(),
                "signal": current_signal,
                "channel": current_channel,
            })
            current_bssid = ""
            current_signal = "N/A"
            current_channel = "N/A"

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        m = ssid_re.match(line)
        if m:
            _flush()
            current_ssid = m.group(1).strip() or "<Hidden SSID>"
            continue

        m = bssid_re.match(line)
        if m:
            _flush()
            current_bssid = m.group(1).lower()
            continue

        m = sig_re.search(line)
        if m and current_bssid:
            current_signal = m.group(1).strip()
            continue

        m = ch_re.search(line)
        if m and current_bssid:
            current_channel = m.group(1).strip()

    _flush()
    return networks


def _split_escaped_colon(line: str) -> List[str]:
    """
    Разбивает строку по неэкранированным ':' с учётом '\\:' внутри полей nmcli.
    Обрабатывает случай экранированного обратного слэша в конце поля.
    """
    parts: List[str] = []
    current = []
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "\\" and i + 1 < n:
            nxt = line[i + 1]
            if nxt == ":":
                current.append(":")
            elif nxt == "\\":
                current.append("\\")
            else:
                current.append(ch)
                current.append(nxt)
            i += 2
            continue
        if ch == ":":
            parts.append("".join(current))
            current = []
            i += 1
            continue
        current.append(ch)
        i += 1
    parts.append("".join(current))
    return parts


def scan_os_wifi_networks() -> List[Dict[str, str]]:
    """Выполняет системное сканирование Wi-Fi точек доступа."""
    system = platform.system().lower()
    if system == "windows":
        try:
            proc = subprocess.run(
                ["netsh", "wlan", "show", "networks", "mode=bssid"],
                capture_output=True,
                timeout=8,
                # без text=True — декодируем сами через _decode_netsh,
                # т.к. кодировка вывода netsh зависит от локали Windows
            )
            if proc.returncode == 0 and proc.stdout:
                return parse_netsh_output(_decode_netsh(proc.stdout))
        except Exception:
            pass
    elif system == "linux":
        try:
            proc = subprocess.run(
                ["nmcli", "-t", "-f", "SSID,BSSID,SIGNAL,CHAN", "--escape", "yes",
                 "dev", "wifi", "list"],
                capture_output=True,
                text=True,
                timeout=8,
            )
            if proc.returncode == 0 and proc.stdout:
                res = []
                for line in proc.stdout.splitlines():
                    parts = _split_escaped_colon(line)
                    if len(parts) >= 4:
                        res.append({
                            "ssid": parts[0] or "<Hidden SSID>",
                            "bssid": parts[1].lower(),
                            "signal": f"{parts[2]}%",
                            "channel": parts[3],
                        })
                return res
        except Exception:
            pass
    return []


def classify_networks(
    raw_networks: List[Dict[str, str]],
    blockchain: PoAhBlockchain,
    now: Optional[float] = None,
) -> List[ScannedNetwork]:
    """Сопоставляет обнаруженные Wi-Fi сети с записями блокчейн-реестра сертификатов."""
    t = time.time() if now is None else now
    results: List[ScannedNetwork] = []

    for net in raw_networks:
        ssid = net.get("ssid", "")
        bssid = net.get("bssid", "").lower()
        signal = net.get("signal", "N/A")
        channel = net.get("channel", "N/A")

        cert = blockchain.get_certificate(bssid)
        if cert is not None:
            if cert.revoked:
                verdict = VERDICT_REVOKED
            elif cert.is_expired(t):
                verdict = VERDICT_EXPIRED
            elif cert.ssid.strip() != ssid.strip():
                verdict = VERDICT_CLONE_SUSPECT
            else:
                verdict = VERDICT_TRUSTED
            results.append(
                ScannedNetwork(
                    ssid=ssid,
                    bssid=bssid,
                    signal=signal,
                    channel=channel,
                    verdict=verdict,
                    verdict_ru=VERDICT_LABELS_RU[verdict],
                    ap_id=cert.ap_id,
                    expires_at=cert.expires_at,
                )
            )
        else:
            # Проверяем, не зарегистрирован ли такой же SSID под другим BSSID (признак Evil Twin)
            same_ssid_certs = [
                c for c in blockchain.find_certificates_by_ssid(ssid)
                if c.ssid.strip() == ssid.strip()
            ] if ssid.strip() else blockchain.find_certificates_by_ssid(ssid)
            verdict = VERDICT_CLONE_SUSPECT if same_ssid_certs else VERDICT_UNKNOWN
            results.append(
                ScannedNetwork(
                    ssid=ssid,
                    bssid=bssid,
                    signal=signal,
                    channel=channel,
                    verdict=verdict,
                    verdict_ru=VERDICT_LABELS_RU[verdict],
                )
            )

    return results