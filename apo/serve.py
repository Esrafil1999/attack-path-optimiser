"""Serve report files on localhost after every command (v0.5).

After a command writes its HTML and PDF reports, the tool starts a
tiny HTTP server bound to 127.0.0.1 (this computer only — nobody on
the network or the internet can reach it) and prints a link like
http://127.0.0.1:PORT/report.pdf. Clicking it opens the report in
the OS default browser (Firefox, Chrome, Brave — whichever the user
uses). Ctrl+C stops the server.

Standard library only (http.server). The server runs in the main
thread until Ctrl+C, or for `--serve-seconds N` seconds when given
(scripted runs, demos, tests). `--no-serve` skips serving entirely;
`--no-open` serves but does not open the browser.
"""

from __future__ import annotations

import functools
import http.server
import socketserver
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002 - stdlib name
        pass


def start_server(directory: str) -> tuple[socketserver.TCPServer, int]:
    """Start the server in a background thread. Returns (server, port)."""
    handler = functools.partial(_QuietHandler, directory=directory)
    server = socketserver.TCPServer(("127.0.0.1", 0), handler)
    server.daemon_threads = True
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


def stop_server(server: socketserver.TCPServer) -> None:
    server.shutdown()
    server.server_close()


def serve_and_wait(directory: str, pdf_name: str, html_name: str,
                   open_browser: bool = True, serve_seconds: float | None = None) -> str:
    """Start the server, print the links, open the PDF, and wait.

    Returns the PDF link. Blocks until Ctrl+C, or for serve_seconds
    when given. The server is always stopped cleanly on the way out.
    """
    server, port = start_server(directory)
    pdf_link = f"http://127.0.0.1:{port}/{pdf_name}"
    html_link = f"http://127.0.0.1:{port}/{html_name}"
    print()
    print("Report (localhost — this computer only, nobody else can reach it):")
    print(f"  PDF : {pdf_link}")
    print(f"  HTML: {html_link}")
    if open_browser:
        try:
            webbrowser.open_new_tab(pdf_link)
            print("  (opened the PDF in your default browser)")
        except Exception as exc:  # browser open is best-effort
            print(f"  (could not open the browser automatically: {exc} — "
                  f"paste the link above into your browser)")
    try:
        if serve_seconds is not None:
            time.sleep(serve_seconds)
        else:
            print("  Press Ctrl+C to stop the local server.")
            while True:
                time.sleep(3600)
    except KeyboardInterrupt:
        print("\nLocal server stopped.")
    finally:
        stop_server(server)
    return pdf_link


def fetch_bytes(url: str, timeout: float = 5.0) -> bytes:
    """Fetch a URL (used by tests to verify the server really serves)."""
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return resp.read()


def report_link(port: int, filename: str) -> str:
    return f"http://127.0.0.1:{port}/{filename}"
