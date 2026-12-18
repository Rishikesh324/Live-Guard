"""In-memory Python diagnostics for the local editor and Chrome extension."""
import json
import re
import socket
import webbrowser
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from llm_sast.live import analyze

ADDRESS = ("127.0.0.1", 51847)
HOST = "%s:%d" % ADDRESS
URL = "http://" + HOST
ASSETS = Path(__file__).parent / "live_extension"
FILES = {"/": ("editor.html", "text/html"), "/guard.js": ("guard.js", "text/javascript"),
         "/style.css": ("style.css", "text/css")}

class Handler(BaseHTTPRequestHandler):
    timeout = 5

    def reject(self, status):
        # Send the decision first. A close with an unread POST body can reset
        # the connection before Windows clients receive the response.
        self.send_error(status)
        try:
            self.connection.shutdown(socket.SHUT_WR)
            self.connection.settimeout(0.1)
            self.rfile.read1(262144)
        except OSError:
            pass

    def log_message(self, *args):
        pass

    def reply(self, data, mime):
        self.send_response(200)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; object-src 'none'")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.headers.get("Host") != HOST or self.path not in FILES:
            return self.send_error(404)
        filename, mime = FILES[self.path]
        self.reply((ASSETS / filename).read_bytes(), mime)

    def do_POST(self):
        origin = self.headers.get("Origin", "")
        if (self.path != "/check" or self.headers.get("Host") != HOST
                or self.headers.get("X-Guard") != "1"
                or not (origin == URL or re.fullmatch(r"chrome-extension://[a-p]{32}", origin))):
            return self.reject(403)
        lengths = self.headers.get_all("Content-Length", [])
        if ("Transfer-Encoding" in self.headers or len(lengths) != 1
                or not re.fullmatch(r"[0-9]{1,10}", lengths[0])):
            return self.reject(400)
        size = int(lengths[0])
        if size > 262144:
            return self.reject(413)
        try:
            body = self.rfile.read(size)
            if len(body) != size:
                return self.reject(400)
            result = analyze(body.decode())
            data = json.dumps(result).encode()
        except Exception:
            return self.send_error(422)
        self.reply(data, "application/json")


if __name__ == "__main__":
    with ThreadingHTTPServer(ADDRESS, Handler) as server:
        print("Live Guard is running at", URL, "\nKeep this window open. Press Ctrl+C to stop.")
        webbrowser.open(URL)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
