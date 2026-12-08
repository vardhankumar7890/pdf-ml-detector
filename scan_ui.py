#!/usr/bin/env python3
"""
scan_ui.py - a small upload page for the scanner. Choose a PDF in the browser, get the explained report.

  python scan_ui.py --model model_v3/model.joblib            # then open http://127.0.0.1:8765

How it works
  The page runs only on this computer (127.0.0.1). A file you upload is saved in a private temporary folder,
  analyzed by scan_pdf.py (static analysis: nothing is opened or run), and the finished report.html is shown.
  Every result is also kept under scan_ui_results/<time>_<name>/ so you can open it again later.

Use it inside the isolated VM, like the analyzer. Python standard library only (no Flask).
"""
import argparse
import datetime
import html
import os
import re
import shutil
import subprocess
import sys
import tempfile
from email.parser import BytesParser
from email.policy import HTTP
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
MAX_BYTES = 50 * 1024 * 1024       # one file
MAX_TOTAL = 300 * 1024 * 1024      # all files of one upload
MAX_FILES = 100
CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; base-uri 'none'"

PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>PDF scanner</title>
<meta name="viewport" content="width=device-width,initial-scale=1"><style>
body{font-family:system-ui,Segoe UI,Arial,sans-serif;background:#f4f5f7;color:#1c2330;margin:0}
.wrap{max-width:640px;margin:8vh auto;padding:0 20px}
.card{background:#fff;border:1px solid #dde1e8;border-radius:12px;padding:28px 28px 24px}
h1{font-size:22px;margin:0 0 6px} p{color:#4a5568;line-height:1.5;margin:6px 0}
.drop{border:2px dashed #aab4c3;border-radius:10px;padding:26px;text-align:center;margin:18px 0;background:#fafbfc}
input[type=file]{font-size:15px;max-width:100%}
button{background:#1f4e9c;color:#fff;border:0;border-radius:8px;padding:11px 22px;font-size:16px;cursor:pointer}
button:hover{background:#173d7c}.note{font-size:13px;color:#667085;margin-top:14px}
.err{background:#fdecea;border:1px solid #f1b5ae;color:#8a1f11;padding:10px 14px;border-radius:8px;margin:12px 0}
.hist a{display:block;padding:4px 0;color:#1f4e9c;text-decoration:none;font-size:14px}
</style></head><body><div class="wrap"><div class="card">
<h1>Static PDF scanner</h1>
<p>Choose one PDF or several. Each is analyzed without being opened or run, and you get the verdict with the reasons behind it.</p>
@@ERROR@@
<form method="post" action="/scan" enctype="multipart/form-data" onsubmit="document.getElementById('go').disabled=true;document.getElementById('go').textContent='Scanning... (can take a minute)';">
<div class="drop"><input type="file" name="pdf" multiple required></div>
<button id="go" type="submit">Scan</button></form>
<p class="note">Runs only on this computer. Up to 100 files, 50 MB each. Keep it inside the isolated machine when the file may be hostile.</p>
@@HISTORY@@
</div></div></body></html>"""


def safe_name(name):
    base = os.path.basename((name or "upload.pdf").replace("\\", "/"))
    base = re.sub(r"[^A-Za-z0-9._-]", "_", base)[:80].lstrip(".") or "upload.pdf"
    return base if base.lower().endswith(".pdf") else base + ".pdf"


class Handler(BaseHTTPRequestHandler):
    server_version = "scan_ui"

    def log_message(self, fmt, *args):
        sys.stderr.write("[scan_ui] " + (fmt % args) + "\n")

    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _host_ok(self):
        host = (self.headers.get("Host") or "").split(":")[0].lower()
        return host in ("127.0.0.1", "localhost", "[::1]")

    def _form(self, error=""):
        hist = ""
        items = sorted(os.listdir(self.server.results_dir), reverse=True)[:8] if os.path.isdir(self.server.results_dir) else []
        if items:
            hist = '<div class="hist"><p><b>Earlier results</b></p>' + "".join(
                f'<a href="/result/{html.escape(i, quote=True)}">{html.escape(i)}</a>' for i in items) + "</div>"
        err = f'<div class="err">{html.escape(error)}</div>' if error else ""
        return PAGE.replace("@@ERROR@@", err).replace("@@HISTORY@@", hist)

    def do_GET(self):
        if not self._host_ok():
            return self._send(403, "Forbidden")
        if self.path in ("/", "/index.html"):
            return self._send(200, self._form())
        m = re.fullmatch(r"/result/([A-Za-z0-9._-]+)", self.path)
        if m:
            rep = os.path.join(self.server.results_dir, m.group(1), "report.html")
            if os.path.isfile(rep):
                return self._send(200, self._wrap(open(rep, encoding="utf-8", errors="replace").read()))
        self._send(404, self._form("Not found."))

    def _wrap(self, report_html):
        bar = ('<div style="font-family:system-ui,Arial;background:#1f4e9c;padding:10px 18px;position:sticky;top:0;z-index:9">'
               '<a href="/" style="color:#fff;text-decoration:none;font-weight:600">&larr; Scan another file</a></div>')
        return re.sub(r"(<body[^>]*>)", lambda m: m.group(1) + bar, report_html, count=1, flags=re.I)

    def do_POST(self):
        if not self._host_ok() or self.path != "/scan":
            return self._send(403, "Forbidden")
        ctype = self.headers.get("Content-Type", "")
        if not ctype.lower().startswith("multipart/form-data"):
            return self._send(400, self._form("Please use the form on this page."))
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = 0
        if n <= 0 or n > MAX_TOTAL + 65536:
            return self._send(413, self._form("The upload is empty or larger than 300 MB in total."))
        body = self.rfile.read(n)
        msg = BytesParser(policy=HTTP).parsebytes(b"Content-Type: " + ctype.encode() + b"\r\n\r\n" + body)
        files = []
        for part in msg.iter_parts():
            if part.get_param("name", header="content-disposition") == "pdf":
                data = part.get_payload(decode=True)
                if data:
                    files.append((part.get_filename() or "upload.pdf", data))
        if not files:
            return self._send(400, self._form("No file received."))
        if len(files) > MAX_FILES:
            return self._send(413, self._form(f"Too many files: the limit is {MAX_FILES} at a time."))
        big = [f for f, d in files if len(d) > MAX_BYTES]
        if big:
            return self._send(413, self._form("A file is larger than 50 MB: " + ", ".join(safe_name(b) for b in big[:3])))
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        label = safe_name(files[0][0])[:-4] if len(files) == 1 else f"{len(files)}_files"
        outdir = os.path.join(self.server.results_dir, f"{stamp}_{label}")
        work = tempfile.mkdtemp(prefix="scan_ui_")
        try:
            folder = os.path.join(work, "in")
            os.makedirs(folder)
            used = set()
            for fname, data in files:
                name = safe_name(fname)
                k = 1
                while name in used:
                    name = f"{safe_name(fname)[:-4]}_{k}.pdf"
                    k += 1
                used.add(name)
                with open(os.path.join(folder, name), "wb") as fh:
                    fh.write(data)
            os.makedirs(outdir, exist_ok=True)
            target = os.path.join(folder, next(iter(used))) if len(files) == 1 else folder
            cmd = [sys.executable, os.path.join(HERE, "scan_pdf.py"), target, "--model", self.server.model,
                   "--out", outdir, "--low", str(self.server.low), "--high", str(self.server.high)]
            try:
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=min(3600, 180 + 90 * len(files)), cwd=HERE)
            except subprocess.TimeoutExpired:
                return self._send(504, self._form("The scan took too long and was stopped. Try fewer files."))
            rep = os.path.join(outdir, "report.html")
            if r.returncode != 0 or not os.path.isfile(rep):
                tail = (r.stderr or r.stdout or "").strip().splitlines()[-3:]
                return self._send(500, self._form("The scan failed: " + " | ".join(tail)))
            return self._send(200, self._wrap(open(rep, encoding="utf-8", errors="replace").read()))
        finally:
            shutil.rmtree(work, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--host", default="127.0.0.1", help="leave as 127.0.0.1 unless you know why you change it")
    ap.add_argument("--results", default=os.path.join(HERE, "scan_ui_results"))
    ap.add_argument("--low", type=float, default=0.30)
    ap.add_argument("--high", type=float, default=0.70)
    a = ap.parse_args()
    if not os.path.isfile(a.model):
        raise SystemExit(f"model file not found: {a.model}")
    os.makedirs(a.results, exist_ok=True)
    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    srv.model, srv.results_dir, srv.low, srv.high = os.path.abspath(a.model), a.results, a.low, a.high
    print(f"Scanner page: http://{a.host}:{a.port}   (Ctrl+C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")


if __name__ == "__main__":
    main()
