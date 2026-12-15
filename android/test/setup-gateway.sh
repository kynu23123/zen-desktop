#!/usr/bin/env bash
set -euo pipefail

root="$RUNNER_TEMP/zen-android"
mkdir -p "$root"
umask 077
wg genkey > "$root/server.key"
wg genkey > "$root/client.key"
server_public="$(wg pubkey < "$root/server.key")"
client_public="$(wg pubkey < "$root/client.key")"
sudo ip link add zenwg type wireguard
sudo ip address add 10.64.73.1/24 dev zenwg
sudo ip -6 address add fd73:73::1/64 dev zenwg nodad
sudo wg set zenwg listen-port 51820 private-key "$root/server.key" peer "$client_public" \
    allowed-ips 10.64.73.2/32,fd73:73::2/128
sudo ip link set zenwg up
sudo ip address add 198.51.100.80/32 dev lo
sudo ip -6 address add 2001:db8:73::80/128 dev lo nodad

cat > "$root/client.conf" <<EOF
[Interface]
Address = 10.64.73.2/32, fd73:73::2/128
PrivateKey = $(cat "$root/client.key")
DNS = 10.64.73.1

[Peer]
PublicKey = $server_public
Endpoint = 10.0.2.2:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 5
EOF

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
    -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
    -keyout "$root/local.key" -out "$root/local.pem" 2>"$root/openssl.log"
touch "$root/upstream-queries.txt"
python3 android/test/fixtures.py "$root/local.pem" "$root/local.key" "$root/upstream-queries.txt" \
    >"$root/fixtures.log" 2>&1 &

cat > "$root/policy.json" <<'EOF'
{"version":1,"ads":[{"action":"block","domain":"ads.zen.test"}]}
EOF
token="$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')"
export ZEN_DOH_ACCESS_TOKEN="$token"
export SSL_CERT_FILE="$root/local.pem"
"$RUNNER_TEMP/zendoh" -listen 127.0.0.1:8443 -policy "$root/policy.json" \
    -upstream https://localhost:8444/dns-query -tls-cert "$root/local.pem" -tls-key "$root/local.key" \
    >"$root/zendoh.log" 2>&1 &

cat > "$root/dnsdist.conf" <<EOF
setLocal("10.64.73.1:53")
setACL({"10.64.73.0/24"})
newServer({
  address="127.0.0.1:8443", tls="openssl", subjectName="localhost",
  caStore="$root/local.pem", validateCertificates=true,
  dohPath="/dns-query/$token/ads-and-trackers",
  checkName="health.zen.test.", checkType="A"
})
EOF
sudo dnsdist --supervised -C "$root/dnsdist.conf" >"$root/dnsdist.log" 2>&1 &

for _ in $(seq 1 35); do
    result="$(dig @10.64.73.1 ready.zen.test A +short +tries=1 +time=1 || true)"
    if [[ "$result" == 198.51.100.80 ]]; then
        printf '%s\n' "Gateway ready: DNS over HTTPS and both route fixtures are listening."
        exit 0
    fi
    sleep 1
done
printf '%s\n' "The gateway DNS bridge did not resolve the readiness fixture." >&2
exit 1
