#!/bin/sh
set -eu
xrdp-keygen xrdp /etc/xrdp/rsakeys.ini >/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=rdp.testbed" \
  -keyout /etc/xrdp/key.pem -out /etc/xrdp/cert.pem 2>/dev/null
exec xrdp --nodaemon
