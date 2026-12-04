#!/bin/sh
# Usage: entrypoint.sh modern|legacy
set -eu
cd /tmp
case "${1:-}" in
  modern)
    # TLS 1.3 only, hybrid post-quantum groups first, ECDSA P-256 certificate.
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout key.pem -out cert.pem -days 30 -subj /CN=tls-modern.testbed \
      -addext subjectAltName=DNS:tls-modern.testbed 2>/dev/null
    exec openssl s_server -quiet -accept 443 -cert cert.pem -key key.pem \
      -tls1_3 -groups X25519MLKEM768:SecP384r1MLKEM1024:X25519 -www
    ;;
  legacy)
    # TLS 1.0 only. The leaf has an RSA-1024 key and a SHA-1 signature from a test CA.
    openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 30 \
      -subj /CN=Testbed-CA 2>/dev/null
    openssl req -newkey rsa:1024 -nodes -keyout key.pem -out leaf.csr \
      -subj /CN=tls-legacy.testbed 2>/dev/null
    openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -set_serial 2 -days 30 \
      -sha1 -out cert.pem 2>/dev/null
    exec openssl s_server -quiet -accept 443 -cert cert.pem -key key.pem -cert_chain ca.pem \
      -tls1 -cipher 'ALL:@SECLEVEL=0' -www
    ;;
  *)
    echo "usage: entrypoint.sh modern|legacy" >&2
    exit 2
    ;;
esac
