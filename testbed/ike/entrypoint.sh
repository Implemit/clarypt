#!/bin/sh
set -eu
cp "/etc/swanctl/profiles/$1.conf" /etc/swanctl/conf.d/probe.conf
psk=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
printf 'secrets {\n  ike-probe { secret = 0x%s }\n}\n' "$psk" > /etc/swanctl/conf.d/secret.conf
/usr/lib/strongswan/charon &
for _ in $(seq 1 50); do
  [ -S /var/run/charon.vici ] && break
  sleep 0.2
done
swanctl --load-all --noprompt
wait
