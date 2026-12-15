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

[Peer]
PublicKey = $server_public
Endpoint = 10.0.2.2:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 5
EOF

python3 android/test/fixtures.py >"$root/fixtures.log" 2>&1 &
for _ in $(seq 1 10); do
    if grep -Fx 'Route fixtures are listening.' "$root/fixtures.log"; then
        exit 0
    fi
    sleep 1
done
cat "$root/fixtures.log" >&2
exit 1
