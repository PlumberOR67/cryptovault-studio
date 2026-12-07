# -*- coding: utf-8 -*-
"""
Локальный веб-сервер для запуска CryptoVault Studio (http://127.0.0.1:8765).
Обеспечивает защищённый localhost-контекст для Web Crypto API.
Автор: Кайролданов Галымжан | Группа ИТЗД 25/23 | Esil University
"""
import functools
import http.server
import os
import socketserver
import threading
import webbrowser

PORT = 8765
WEB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")


def main():
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=WEB_DIR)
    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer(("127.0.0.1", PORT), handler) as httpd:
        url = f"http://127.0.0.1:{PORT}/"
        print("=" * 64)
        print("  CryptoVault Studio — Esil University (ИТЗД 25/23)")
        print("  Автор: Кайролданов Галымжан")
        print(f"  Откройте в браузере: {url}")
        print("  Для остановки нажмите Ctrl+C")
        print("=" * 64)
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nСервер остановлен.")


if __name__ == "__main__":
    main()
