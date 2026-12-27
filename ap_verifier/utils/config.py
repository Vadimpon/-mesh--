"""
Детерминированная генерация ключей эталонных mesh-узлов и конфигурация сети.
"""

from functools import lru_cache
from typing import Dict, Tuple

from ap_verifier.core.crypto import generate_keypair

REFERENCE_NODE_IDS = [
    "mesh-node-1",
    "mesh-node-2",
    "mesh-node-3",
    "mesh-node-4",
    "mesh-node-5",
]


@lru_cache(maxsize=1)
def _build_reference_node_keys() -> Tuple[Tuple[str, Tuple[int, str]], ...]:
    """
    Внутренний кэш: детерминированные ключевые пары для 5 эталонных mesh-узлов.
    Возвращает неизменяемый кортеж, чтобы исключить порчу кэша.
    """
    result = []
    for nid in REFERENCE_NODE_IDS:
        seed = f"PGU-POAH-REFERENCE-NODE-{nid}".encode("utf-8")
        result.append((nid, generate_keypair(seed=seed)))
    return tuple(result)


def get_reference_node_keys() -> Dict[str, Tuple[int, str]]:
    """
    Возвращает детерминированные ключевые пары (priv_key, pub_key_hex)
    для 5 эталонных mesh-узлов, чтобы генезис-блок был идентичен на всех узлах.
    Возвращает копию — вызывающий код не может испортить кэш.
    """
    return dict(_build_reference_node_keys())