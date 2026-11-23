"""SecureRoot VAPT360 local lab: a deliberately weak web application.

FOR THE ISOLATED LAB NETWORK ONLY (vapt360_scanner_lab, internal, no egress).
Standard library only; runs as an unprivileged user in a read-only container.

Planted, harmless weaknesses for the passive scanners to observe:
* no Content-Security-Policy, X-Frame-Options, X-Content-Type-Options,
  Strict-Transport-Security or Referrer-Policy headers;
* a session cookie without HttpOnly / Secure / SameSite;
* a version-revealing Server header and X-Powered-By;
* an HTML form posting a password over plain HTTP;
* /api/ endpoints and an OpenAPI document with weak security declarations.

Nothing here stores data, executes input or reaches any other host.
"""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = """<!doctype html>
<html><head><title>VAPT360 Lab Shop</title></head>
<body>
<h1>VAPT360 Lab Shop</h1>
<p>This is an intentionally insecure training target inside the isolated lab.</p>
<ul><li><a href="/login">Sign in</a></li><li><a href="/products">Products</a></li><li><a href="/api/health">API health</a></li></ul>
</body></html>"""

LOGIN = """<!doctype html>
<html><head><title>Sign in</title></head>
<body><h1>Sign in</h1>
<form method="post" action="/login"><input name="user"><input name="password" type="password"><button>Sign in</button></form>
</body></html>"""

PRODUCTS = """<!doctype html>
<html><head><title>Products</title></head>
<body><h1>Products</h1><ul><li>Widget</li><li>Gadget</li></ul><a href="/">Home</a></body></html>"""

OPENAPI = {
    "openapi": "3.0.3",
    "info": {"title": "VAPT360 Lab API", "version": "1.0.0"},
    "servers": [{"url": "http://10.250.250.10/api"}],
    "paths": {
        "/health": {"get": {"responses": {"200": {"description": "ok"}}}},
        "/orders/{id}": {"get": {"parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}],
                                  "responses": {"200": {"description": "an order"}}}},
        "/admin/users": {"delete": {"responses": {"204": {"description": "deleted"}}}},
    },
}


class Handler(BaseHTTPRequestHandler):
    server_version = "LabHTTP/0.9"
    sys_version = "Python/3.12"

    def _send(self, status: int, body: str, content_type: str = "text/html; charset=utf-8", cookie: bool = False) -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Powered-By", "LabFramework/1.2.3")
        if cookie:
            self.send_header("Set-Cookie", "SESSIONID=lab-session-not-a-secret; Path=/")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802 - http.server API
        path = self.path.split("?", 1)[0]
        if path == "/":
            self._send(200, PAGE, cookie=True)
        elif path == "/login":
            self._send(200, LOGIN, cookie=True)
        elif path == "/products":
            self._send(200, PRODUCTS)
        elif path in ("/api/health", "/api", "/api/"):
            self._send(200, json.dumps({"status": "ok"}), "application/json")
        elif path in ("/openapi.json", "/api/openapi.json"):
            self._send(200, json.dumps(OPENAPI), "application/json")
        elif path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /admin\n", "text/plain")
        else:
            self._send(404, "<h1>Not found</h1>")

    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    def do_POST(self) -> None:  # noqa: N802
        length = min(int(self.headers.get("Content-Length") or 0), 4096)
        self.rfile.read(length)   # discarded: nothing is stored or echoed
        self._send(200, "<p>Sign-in is not implemented in the lab.</p>")

    def log_message(self, fmt: str, *args) -> None:
        print(f"lab-web {self.address_string()} {fmt % args}", flush=True)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 80), Handler).serve_forever()
