#!/bin/sh
# Usage: entrypoint.sh modern|legacy
set -eu
ssh-keygen -A >/dev/null
case "${1:-}" in
  modern)
    # OpenSSH defaults: mlkem768x25519-sha256 first.
    exec /usr/sbin/sshd -D -e
    ;;
  legacy)
    # No post-quantum key exchange; SHA-1 key exchange and ssh-rsa allowed.
    exec /usr/sbin/sshd -D -e \
      -o KexAlgorithms=curve25519-sha256,diffie-hellman-group14-sha1 \
      -o HostKeyAlgorithms=ssh-ed25519,ssh-rsa \
      -o MACs=hmac-sha2-256,hmac-sha1
    ;;
  *)
    echo "usage: entrypoint.sh modern|legacy" >&2
    exit 2
    ;;
esac
