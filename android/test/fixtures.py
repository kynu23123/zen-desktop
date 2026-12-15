"""TCP fixtures that identify traffic from the test WireGuard peer."""
import socket
import socketserver
import threading


class Probe(socketserver.BaseRequestHandler):
    def handle(self):
        inside = self.client_address[0] in {"10.64.73.2", "fd73:73::2"}
        self.request.sendall(b"through-zen" if inside else b"outside-zen")


class IPv6Server(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET6


for server in (
    socketserver.ThreadingTCPServer(("127.0.0.1", 18081), Probe),
    socketserver.ThreadingTCPServer(("198.51.100.80", 18081), Probe),
    IPv6Server(("2001:db8:73::80", 18081), Probe),
):
    threading.Thread(target=server.serve_forever, daemon=True).start()

print("Route fixtures are listening.", flush=True)
threading.Event().wait()
