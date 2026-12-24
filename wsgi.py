# -*- coding: utf-8 -*-
"""غلاف WSGI للوحة سينتينل — للاستضافة اللي بتشغّل WSGI (زي PythonAnywhere).
بيستخدم نفس app.py بالحرف، مفيش أي منطق تاني هنا.
"""
import io
from app import H

class _Stub:
    server_name = "sentinel"
    server_port = 80
    def get_app(self):
        return None

class _Collector:
    def __init__(self):
        self.data = b""
    def write(self, b):
        self.data += b
    def flush(self):
        pass

def application(environ, start_response):
    method = environ.get("REQUEST_METHOD", "GET")
    path = environ.get("PATH_INFO", "/") or "/"
    qs = environ.get("QUERY_STRING", "")
    target = path + (("?" + qs) if qs else "")
    n = int(environ.get("CONTENT_LENGTH") or 0)
    body = environ["wsgi.input"].read(n) if n else b""
    lines = ["%s %s HTTP/1.1" % (method, target)]
    for k, v in environ.items():
        if k.startswith("HTTP_"):
            lines.append("%s: %s" % (k[5:].replace("_", "-").title(), v))
    if environ.get("CONTENT_TYPE"):
        lines.append("Content-Type: " + environ["CONTENT_TYPE"])
    if n:
        lines.append("Content-Length: %d" % n)
    if not any(l.lower().startswith("host:") for l in lines):
        lines.append("Host: " + (environ.get("HTTP_HOST") or "localhost"))
    raw = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace") + body

    out = _Collector()
    h = H.__new__(H)
    h.rfile = io.BytesIO(raw)
    h.wfile = out
    h.client_address = ("0.0.0.0", 0)
    h.server = _Stub()
    h.request = None
    h.close_connection = True
    h.handle()
    data = out.data
    head, _, payload = data.partition(b"\r\n\r\n")
    head_lines = head.decode("latin-1", "replace").split("\r\n")
    status_line = head_lines[0] if head_lines else "HTTP/1.1 500 Internal Server Error"
    try:
        code = int(status_line.split()[1])
    except Exception:
        code = 500
    headers = []
    for line in head_lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            if k.strip().lower() not in ("content-length", "connection", "transfer-encoding"):
                headers.append((k.strip(), v.strip()))
    start_response("%d %s" % (code, status_line.split(None, 2)[2] if len(status_line.split(None, 2)) > 2 else "OK"), headers)
    return [payload]

app = application
