"""Synthetic upstream DNS and egress endpoints for the Android CI gateway."""
import http.server
import ipaddress
import socket
import socketserver
import ssl
import struct
import sys
import threading


def question(wire):
    labels = []
    index = 12
    while wire[index]:
        size = wire[index]
        if size > 63 or len(wire) < index + size + 5:
            raise ValueError("Unexpected DNS question")
        labels.append(wire[index + 1:index + size + 1].decode("ascii").lower())
        index += size + 1
    qtype, qclass = struct.unpack_from("!HH", wire, index + 1)
    return ".".join(labels), qtype, qclass, wire[12:index + 5]


class Upstream(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            size = int(self.headers["Content-Length"])
            if not 12 <= size <= 4096:
                raise ValueError("Invalid request size")
            wire = self.rfile.read(size)
            name, kind, qclass, qwire = question(wire)
        except (KeyError, TypeError, ValueError, IndexError, struct.error):
            self.send_error(400)
            return
        with open(sys.argv[3], "a", encoding="ascii") as events:
            events.write(name + "\n")
        data = b""
        if qclass == 1 and kind in (1, 28):
            data = ipaddress.ip_address("198.51.100.80" if kind == 1 else "2001:db8:73::80").packed
        reply = wire[:2] + struct.pack("!HHHHH", 0x8180, 1, int(bool(data)), 0, 0) + qwire
        if data:
            reply += b"\xc0\x0c" + struct.pack("!HHIH", kind, qclass, 0, len(data)) + data
        self.send_response(200)
        self.send_header("Content-Type", "application/dns-message")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)

    def log_message(self, *args):
        pass


class Probe(socketserver.BaseRequestHandler):
    def handle(self):
        address = ipaddress.ip_address(self.client_address[0])
        inside = address in (ipaddress.ip_address("10.64.73.2"), ipaddress.ip_address("fd73:73::2"))
        self.request.sendall(b"through-zen" if inside else b"outside-zen")


class IPv6Server(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET6


for server in (
    socketserver.ThreadingTCPServer(("198.51.100.80", 18081), Probe),
    IPv6Server(("2001:db8:73::80", 18081), Probe),
):
    threading.Thread(target=server.serve_forever, daemon=True).start()

upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 8444), Upstream)
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(sys.argv[1], sys.argv[2])
upstream.socket = tls.wrap_socket(upstream.socket, server_side=True)
upstream.serve_forever()
