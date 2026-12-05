# strongSwan 6 IKEv2 responders. The pre-shared key is made at start, so none is stored in the repo.
FROM alpine:3.24
RUN apk add --no-cache strongswan
COPY modern.conf legacy.conf /etc/swanctl/profiles/
COPY entrypoint.sh /entrypoint.sh
# nosemgrep: dockerfile.security.missing-user-entrypoint.missing-user-entrypoint -- test-only server on a private CI network
ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]
