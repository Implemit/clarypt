# Postfix, OpenLDAP and PostgreSQL with TLS behind their plaintext openings.
# Certificates and the database password are made at start, so none are stored in the repo.
FROM alpine:3.24
RUN apk add --no-cache postfix openldap postgresql18 openssl
COPY entrypoint.sh /entrypoint.sh
# nosemgrep: dockerfile.security.missing-user-entrypoint.missing-user-entrypoint -- test-only server on a private CI network
ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]
