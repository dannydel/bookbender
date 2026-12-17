import http.server
import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import bookbender as L

# unit checks of the formatter/helper
assert L._human_bytes(0) == "0 B"
assert L._human_bytes(1024) == "1.0 KB"
assert L._human_bytes(1536) == "1.5 KB"
assert L._human_bytes(3 * 1024 * 1024) == "3.0 MB"
print("PASS _human_bytes")

# exercise the no-total / tty paths directly (no crash expected)
L._print_progress(2048, None, time.time(), False, False)
L._print_progress(2048, 4096, time.time(), True, True)

PAYLOAD = bytes(range(256)) * 8192  # 2 MB


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(PAYLOAD)))
        self.end_headers()
        self.wfile.write(PAYLOAD)

    def log_message(self, *args):
        pass


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()

url = "http://127.0.0.1:%d/data" % port
got = L.download_publication(url)
assert got == PAYLOAD, "download mismatch"
print("PASS download: %d bytes" % len(got))
srv.shutdown()
