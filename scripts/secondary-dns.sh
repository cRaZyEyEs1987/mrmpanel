#!/usr/bin/env bash
# Turn another server into a secondary DNS server for a mrmpanel server.
# It runs only PowerDNS (in Docker) and copies every zone from the main server.
#
#   sudo bash secondary-dns.sh --primary 203.0.113.5
#
# First add this server's IP in the panel (Nameservers page): the main server
# only lets listed addresses copy its zones.
#   sudo bash secondary-dns.sh --remove
set -euo pipefail

IMAGE="powerdns/pdns-auth-49:4.9.21"
NAME="mrmpanel-secondary-dns"
CONF_DIR="/etc/mrmpanel-secondary-dns"
CATALOG="catalog.mrmpanel"

die() { echo "ERROR: $*" >&2; exit 1; }
say() { echo "==> $*"; }

PRIMARY="" LISTEN="" REMOVE=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --primary) PRIMARY="${2:-}"; shift 2 ;;
    --listen) LISTEN="${2:-}"; shift 2 ;;
    --remove) REMOVE=1; shift ;;
    *) die "unknown option: $1" ;;
  esac
done

[[ $EUID -eq 0 ]] || die "run as root (sudo)"

if [[ "$REMOVE" == "1" ]]; then
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  docker volume rm "$NAME" >/dev/null 2>&1 || true
  rm -rf "$CONF_DIR"
  say "secondary DNS removed"
  exit 0
fi

ipv4='^([0-9]{1,3}\.){3}[0-9]{1,3}$'
[[ "$PRIMARY" =~ $ipv4 ]] || die "--primary needs the main server's IPv4 address"
[[ -n "$LISTEN" ]] || LISTEN="$(ip -4 route get "$PRIMARY" | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1)"
[[ "$LISTEN" =~ $ipv4 ]] || die "could not work out this server's IP; pass --listen"
[[ "$LISTEN" != "$PRIMARY" ]] || die "run this on a second server, not on the main one"

if ! command -v docker >/dev/null 2>&1; then
  say "installing Docker"
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker.io >/dev/null
  elif command -v dnf >/dev/null 2>&1; then
    dnf -y -q install dnf-plugins-core
    dnf config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo
    dnf -y -q install docker-ce docker-ce-cli containerd.io
  else
    die "install Docker first, then run this again"
  fi
fi
systemctl enable --now docker >/dev/null 2>&1 || true

docker rm -f "$NAME" >/dev/null 2>&1 || true
if ss -H -lntu "src ${LISTEN}:53 or src 0.0.0.0:53" | grep -q .; then
  die "something already answers DNS on ${LISTEN}:53 (BIND, dnsmasq?). Use a server without a DNS service."
fi

mkdir -p "$CONF_DIR"
cat > "$CONF_DIR/pdns.conf" <<CONF
launch=gsqlite3
gsqlite3-database=/var/lib/powerdns/pdns.sqlite3
gsqlite3-dnssec
local-address=0.0.0.0
secondary=yes
allow-notify-from=${PRIMARY}
xfr-cycle-interval=60
CONF
chmod 644 "$CONF_DIR/pdns.conf"

say "starting PowerDNS on ${LISTEN}:53"
docker run -d --name "$NAME" --restart unless-stopped \
  -p "${LISTEN}:53:53/udp" -p "${LISTEN}:53:53/tcp" \
  -v "$CONF_DIR/pdns.conf:/etc/powerdns/pdns.conf:ro,Z" \
  -v "$NAME:/var/lib/powerdns" "$IMAGE" >/dev/null
sleep 3
[[ "$(docker inspect -f '{{.State.Running}}' "$NAME")" == "true" ]] || die "PowerDNS did not start: docker logs $NAME"

util() { docker exec "$NAME" pdnsutil "$@" >/dev/null; }
util list-zone "$CATALOG" 2>/dev/null || util create-secondary-zone "$CATALOG" "$PRIMARY"
util change-secondary-zone-primary "$CATALOG" "$PRIMARY"
util set-kind "$CATALOG" consumer
docker restart "$NAME" >/dev/null
sleep 5
if docker logs --since 5s "$NAME" 2>&1 | grep -q "Fatal error"; then
  die "PowerDNS did not start: docker logs $NAME"
fi

if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  ufw allow 53 >/dev/null
elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd -q --permanent --add-service=dns && firewall-cmd -q --reload
fi

say "done. In the panel, open Nameservers: this server should show all domains in step within a minute or two."
