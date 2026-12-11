"""In-memory Python diagnostics for the local editor and Chrome extension."""
import json
import re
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
            return self.send_error(403)
        try:
            size = int(self.headers.get("Content-Length", "-1"))
            if not 0 <= size <= 262144:
                return self.send_error(413)
            result = analyze(self.rfile.read(size).decode())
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
