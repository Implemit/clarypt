# OpenSSL 3.5 test server. Keys are made at start, so none are stored in the repo.
FROM alpine:3.22
RUN apk add --no-cache openssl
COPY entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]
