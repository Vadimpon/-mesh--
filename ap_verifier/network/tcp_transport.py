"""
Модуль сетевого транспорта на базе TCP с передачей структурированных
сообщений в текстовом формате JSON (одно JSON-сообщение на строку, NDJSON).
"""

import json
import socket
import socketserver
import threading
from typing import Callable, Dict, Any, Optional


def send_json_line(sock: socket.socket, message: Dict[str, Any]) -> None:
    raw = (json.dumps(message, ensure_ascii=False) + "\n").encode("utf-8")
    sock.sendall(raw)


def recv_json_line(sock: socket.socket, timeout: float = 5.0) -> Optional[Dict[str, Any]]:
    """
    Читает ОДНО JSON-сообщение (NDJSON).

    ВНИМАНИЕ: функция рассчитана на протокол «один запрос — один ответ» и
    используется в tcp_request(). Если в буфере окажется несколько строк,
    остаток будет отброшен. Для потоковой обработки нескольких сообщений
    используйте _JSONLineRequestHandler (серверная сторона).
    """
    sock.settimeout(timeout)
    buf = bytearray()
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            if not buf:
                return None
            break
        buf.extend(chunk)
        if b"\n" in buf:
            line, _ = buf.split(b"\n", 1)
            return json.loads(line.decode("utf-8"))
        if len(buf) > 1024 * 1024:
            raise ValueError("Превышен максимальный размер JSON-сообщения (1 МБ)")
    return json.loads(buf.decode("utf-8"))


def tcp_request(host: str, port: int, message: Dict[str, Any], timeout: float = 5.0) -> Dict[str, Any]:
    """Выполняет синхронный запрос-ответ по TCP в формате JSON-строк."""
    with socket.create_connection((host, port), timeout=timeout) as sock:
        send_json_line(sock, message)
        resp = recv_json_line(sock, timeout=timeout)
        if resp is None:
            raise ConnectionError("Удалённый узел закрыл соединение без ответа")
        return resp


class ThreadedJSONTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address, handler_callback: Callable[[Dict[str, Any], tuple], Dict[str, Any]]):
        self.handler_callback = handler_callback
        super().__init__(server_address, _JSONLineRequestHandler)


class _JSONLineRequestHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(10.0)
        buf = bytearray()
        while True:
            try:
                chunk = self.request.recv(4096)
            except (socket.timeout, ConnectionResetError):
                break
            if not chunk:
                break
            buf.extend(chunk)
            while b"\n" in buf:
                line, rest = buf.split(b"\n", 1)
                buf = bytearray(rest)
                if not line.strip():
                    continue
                try:
                    msg = json.loads(line.decode("utf-8"))
                    response = self.server.handler_callback(msg, self.client_address)
                except Exception as exc:
                    response = {"type": "ERROR", "error": str(exc)}
                if response is not None:
                    try:
                        send_json_line(self.request, response)
                    except OSError:
                        return


class JSONTCPNodeServer:
    """Обёртка фонового TCP-сервера JSON-линий."""

    def __init__(self, host: str, port: int, handler: Callable[[Dict[str, Any], tuple], Dict[str, Any]]):
        self.server = ThreadedJSONTCPServer((host, port), handler)
        self.host, self.port = self.server.server_address
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()