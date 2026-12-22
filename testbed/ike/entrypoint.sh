#!/bin/sh
set -eu
cp "/etc/swanctl/profiles/$1.conf" /etc/swanctl/conf.d/probe.conf
psk=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
printf 'secrets {\n  ike-probe { secret = 0x%s }\n}\n' "$psk" > /etc/swanctl/conf.d/secret.conf
/usr/lib/strongswan/charon &
daemon=$!
# A stopped container can retain the socket. Wait for a response from this daemon.
for _ in $(seq 1 50); do
  kill -0 "$daemon" || exit 1
  if swanctl --list-conns >/dev/null 2>&1; then
    swanctl --load-all --noprompt
    wait "$daemon"
    exit $?
  fi
  sleep 0.2
done
echo "The IKE test daemon did not become ready." >&2
exit 1
