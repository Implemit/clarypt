#!/bin/sh
# Usage: entrypoint.sh smtp|ldap|postgres
set -eu
mkdir -p /srv/tls
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=$1.testbed" \
  -keyout /srv/tls/key.pem -out /srv/tls/cert.pem 2>/dev/null
case "$1" in
smtp)
  postconf -e myhostname=smtp.testbed inet_interfaces=all maillog_file=/dev/stdout \
    smtpd_tls_security_level=may smtpd_peername_lookup=no \
    smtpd_tls_cert_file=/srv/tls/cert.pem smtpd_tls_key_file=/srv/tls/key.pem
  exec postfix start-fg
  ;;
ldap)
  mkdir -p /run/openldap
  chown -R ldap:ldap /srv/tls /run/openldap
  cat > /etc/openldap/slapd.conf <<CONF
include /etc/openldap/schema/core.schema
pidfile /run/openldap/slapd.pid
TLSCertificateFile /srv/tls/cert.pem
TLSCertificateKeyFile /srv/tls/key.pem
CONF
  exec slapd -d 0 -u ldap -g ldap -f /etc/openldap/slapd.conf -h ldap:///
  ;;
postgres)
  data=/var/lib/postgresql/data
  mkdir -p "$data" /run/postgresql
  head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' > /tmp/pw
  chmod 600 /srv/tls/key.pem
  chown -R postgres:postgres /var/lib/postgresql /run/postgresql /srv/tls /tmp/pw
  su postgres -s /bin/sh -c "initdb -D $data --auth=scram-sha-256 --pwfile=/tmp/pw" >/dev/null
  rm /tmp/pw
  echo "hostssl all all 0.0.0.0/0 scram-sha-256" >> "$data/pg_hba.conf"
  exec su postgres -s /bin/sh -c "postgres -D $data -c listen_addresses='*' -c ssl=on \
    -c ssl_cert_file=/srv/tls/cert.pem -c ssl_key_file=/srv/tls/key.pem"
  ;;
*)
  echo "unknown mode: $1" >&2
  exit 2
  ;;
esac
