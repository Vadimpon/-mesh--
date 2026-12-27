"""
Система журналирования событий информационной безопасности.
Фиксирует попытки подключения, результаты верификации, диагностические коды отказа,
регистрацию/отзыв сертификатов и изменения рейтингов доверия mesh-узлов.
"""

import json
import sys
import threading
import time
import uuid
from collections import deque
from typing import Dict, Any, List, Optional


class SecurityEventLogger:
    def __init__(self, log_file: str = "security_events.jsonl", max_memory_events: int = 1000):
        self.log_file = log_file
        self._events = deque(maxlen=max_memory_events)
        self._lock = threading.Lock()

    def log_event(
        self,
        category: str,
        status: str,
        code: str,
        message: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        entry = {
            "id": uuid.uuid4().hex,
            "timestamp": time.time(),
            "time_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
            "category": category,
            "status": status,
            "code": code,
            "message": message,
            "details": details or {},
        }
        # Обновление in-memory буфера под локом — быстро и потокобезопасно
        with self._lock:
            self._events.append(entry)
        # I/O выполняем вне лока, чтобы не блокировать другие потоки логирования.
        # Порядок записей в файл может не совпадать с порядком в _events — для логов допустимо.
        try:
            with open(self.log_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError as exc:
            # Не роняем приложение из-за лога, но фиксируем проблему в stderr
            print(f"[SecurityEventLogger] Не удалось записать событие в {self.log_file}: {exc}", file=sys.stderr)
        return entry

    def get_events(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            items = list(self._events)
            return list(reversed(items[-limit:]))