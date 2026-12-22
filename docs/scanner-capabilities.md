# Scanner capabilities

Made by `clarypt capabilities --markdown`. Do not edit by hand.

A raw probe shows what a server **selected**. A finished handshake with a real client shows it **completes** key exchange with that method. A method that is selected but that no engine here can complete is reported as "selected, not confirmed", never as a pass. Anything not listed is reported as untested.

## TLS key exchange groups

Each group is offered alone in TLS 1.3 with an empty key share, so the server names its choice without any key being made. Scanner nodes and release builds then complete it with rustls (aws-lc-rs) or, for groups rustls lacks, OpenSSL 3.5 or later.

| Group | Code | Status | Selected | rustls completes | OpenSSL completes |
|---|---|---|---|---|---|
| X25519MLKEM768 | 0x11EC | Hybrid post-quantum | Yes | Yes | Yes |
| SecP256r1MLKEM768 | 0x11EB | Hybrid post-quantum | Yes | Yes | Yes |
| SecP384r1MLKEM1024 | 0x11ED | Hybrid post-quantum | Yes | No | Yes |
| MLKEM512 | 0x0200 | Post-quantum | Yes | No | Yes |
| MLKEM768 | 0x0201 | Post-quantum | Yes | Yes | Yes |
| MLKEM1024 | 0x0202 | Post-quantum | Yes | Yes | Yes |
| X25519Kyber768Draft00 (pre-standard) | 0x6399 | Hybrid post-quantum | Yes | No | No |
| SecP256r1Kyber768Draft00 (pre-standard) | 0x639A | Hybrid post-quantum | Yes | No | No |
| x25519 | 0x001D | Quantum-vulnerable | Yes | Yes | Yes |
| x448 | 0x001E | Quantum-vulnerable | Yes | No | Yes |
| secp256r1 | 0x0017 | Quantum-vulnerable | Yes | Yes | Yes |
| secp384r1 | 0x0018 | Quantum-vulnerable | Yes | Yes | Yes |
| secp521r1 | 0x0019 | Quantum-vulnerable | Yes | No | Yes |
| ffdhe2048 | 0x0100 | Quantum-vulnerable | Yes | No | Yes |
| ffdhe3072 | 0x0101 | Quantum-vulnerable | Yes | No | Yes |
| ffdhe4096 | 0x0102 | Quantum-vulnerable | Yes | No | Yes |
| ffdhe6144 | 0x0103 | Quantum-vulnerable | Yes | No | Yes |
| ffdhe8192 | 0x0104 | Quantum-vulnerable | Yes | No | Yes |
| secp224r1 | 0x0015 | Broken today | Yes | No | No |
| secp192r1 | 0x0013 | Broken today | Yes | No | No |

TLS 1.2 and earlier: versions SSLv3 to TLS 1.2, every cipher suite and the server's order are enumerated, and the certificate chain and key exchange parameters are read from the plaintext handshake.

## Client certificates (mutual TLS)

Every TLS scan checks whether the server asks for a client certificate during the handshake. TLS 1.2 and earlier send the request in plaintext, so it is read from the suite enumeration with no extra connection. TLS 1.3 encrypts it, so one extra handshake with rustls records it and sends no certificate. The result names the TLS version, the address, the client signature schemes the server accepts and the CA names it lists. A server that requests a certificate and accepts SHA-1 or MD5 client signatures is a finding to fix now. rustls passes on only the schemes TLS 1.3 allows, so SHA-1 and MD5 are read from TLS 1.2 and earlier only. A request with no post-quantum client signature scheme is tracked as blocked, not as a fix: the ML-DSA codes for TLS (0x0904 to 0x0906) come from draft-ietf-tls-mldsa, which is not a published RFC yet. A handshake that fails before the request would arrive is reported as not tested, never as a pass.

## SSH key exchange

The server's KEXINIT list is read for every method. A key exchange is then completed with russh where it supports the method, checking the server's signature with an Ed25519 or ECDSA host key.

| Method | Status | Advertised | russh completes |
|---|---|---|---|
| `mlkem768x25519-sha256` | Hybrid post-quantum | Yes | Yes |
| `mlkem768nistp256-sha256` (pre-standard) | Hybrid post-quantum | Yes | No |
| `mlkem1024nistp384-sha384` (pre-standard) | Hybrid post-quantum | Yes | No |
| `sntrup761x25519-sha512` (pre-standard) | Hybrid post-quantum | Yes | No |
| `sntrup761x25519-sha512@openssh.com` (pre-standard) | Hybrid post-quantum | Yes | No |
| `curve25519-sha256` | Quantum-vulnerable | Yes | Yes |
| `curve25519-sha256@libssh.org` | Quantum-vulnerable | Yes | Yes |
| `curve448-sha512` | Quantum-vulnerable | Yes | No |
| `ecdh-sha2-nistp256` | Quantum-vulnerable | Yes | Yes |
| `ecdh-sha2-nistp384` | Quantum-vulnerable | Yes | Yes |
| `ecdh-sha2-nistp521` | Quantum-vulnerable | Yes | Yes |
| `diffie-hellman-group14-sha256` | Quantum-vulnerable | Yes | Yes |
| `diffie-hellman-group15-sha512` | Quantum-vulnerable | Yes | Yes |
| `diffie-hellman-group16-sha512` | Quantum-vulnerable | Yes | Yes |
| `diffie-hellman-group17-sha512` | Quantum-vulnerable | Yes | Yes |
| `diffie-hellman-group18-sha512` | Quantum-vulnerable | Yes | Yes |
| `diffie-hellman-group-exchange-sha256` | Quantum-vulnerable | Yes | Yes |
| `diffie-hellman-group1-sha1` | Broken today | Yes | Yes |
| `diffie-hellman-group14-sha1` | Broken today | Yes | Yes |
| `diffie-hellman-group-exchange-sha1` | Broken today | Yes | Yes |

## Not assessed

- The TLS handshake in QUIC and HTTP/3, including key exchange and certificates: clarypt scan --quic lists only the QUIC versions a server offers
- The leg from a CDN or load balancer to the origin server, unless the origin is scanned itself
- Client certificate requests made after the handshake, such as TLS 1.3 post-handshake auth or TLS 1.2 renegotiation for one URL path
- Post-quantum SSH host keys: none are standard yet; host keys are read and listed
