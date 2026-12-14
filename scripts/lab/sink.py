"""
rexdr - Validation lab
sink.py - HTTP sink for beacon and exfiltration emulation

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Runs on the lab "sink" host. Answers beacon requests with 204 and
          accepts uploads, discarding the bytes as they arrive so a large
          emulated exfiltration never touches the disk. Standard library
          only, so it runs on any lab Linux host with Python 3.

Usage   : python3 sink.py --port 8080
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Coverage is proven, not declared."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ============================================================================


class Sink(BaseHTTPRequestHandler):
    server_version = "rexdr-lab-sink"

    def do_GET(self) -> None:
        self.send_response(204)
        self.end_headers()

    def do_POST(self) -> None:
        remaining = int(self.headers.get("Content-Length") or 0)
        received = 0
        if remaining:
            while remaining > 0:
                chunk = self.rfile.read(min(1 << 20, remaining))
                if not chunk:
                    break
                received += len(chunk)
                remaining -= len(chunk)
        else:  # chunked transfer encoding
            while True:
                size = int(self.rfile.readline().strip() or b"0", 16)
                if size == 0:
                    self.rfile.readline()
                    break
                received += len(self.rfile.read(size))
                self.rfile.readline()
        body = f"received {received} bytes\n".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args) -> None:
        print(f"{self.client_address[0]} {fmt % args}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8080)
    port = parser.parse_args().port
    print(f"REXDR lab sink listening on :{port}")
    ThreadingHTTPServer(("0.0.0.0", port), Sink).serve_forever()
