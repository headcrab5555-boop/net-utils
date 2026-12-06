"""HTTP and UDP destinations bound only to guest loopback aliases."""
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socket
import sys
import threading

ROLE = sys.argv[1]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(ROLE.encode())

    def do_POST(self):
        body = self.rfile.read(int(self.headers['Content-Length']))
        self.send_response(200)
        self.end_headers()
        self.wfile.write((ROLE + ':' + hashlib.sha256(body).hexdigest()).encode())


def udp(address):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((address, 18081))
        while True:
            data, peer = sock.recvfrom(65535)
            sock.sendto(ROLE.encode() + b':' + data, peer)


for ip in ('127.0.0.1', '5.255.255.5', '1.1.1.2'):
    threading.Thread(target=udp, args=(ip,), daemon=True).start()
    threading.Thread(target=ThreadingHTTPServer((ip, 18081), Handler).serve_forever, daemon=True).start()
threading.Event().wait()
