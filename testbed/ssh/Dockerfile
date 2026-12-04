# OpenSSH 10 test server. Host keys are made at start, so none are stored in the repo.
FROM alpine:3.22
RUN apk add --no-cache openssh-server
COPY entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]
