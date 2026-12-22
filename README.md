# clarypt

Check a server for cryptography that quantum computers will break, and for weak
cryptography you should already have removed.

```bash
clarypt scan example.com
clarypt scan mail.example.com:587 --starttls smtp
clarypt scan example.com --ssh
clarypt discover example.com
clarypt mail example.com
clarypt dnssec example.com
clarypt oidc https://accounts.example.com
clarypt saml https://idp.example.com/metadata
clarypt ike vpn.example.com
clarypt code ./my-app --cbom app.cbom.json
```

clarypt connects to the server and tests what it really does. It does not trust what
the server says it supports.

- **TLS:** versions from SSL 3.0 to TLS 1.3, every cipher suite with the server's
  order, key exchange groups including X25519MLKEM768, SecP256r1MLKEM768 and
  SecP384r1MLKEM1024, key exchange sizes, and every certificate it is shown.
- **STARTTLS:** SMTP, IMAP, POP3, FTP, LDAP, PostgreSQL, MySQL and RDP (`--starttls rdp` runs the X.224 negotiation first).
- **SSH:** key exchange, host keys, ciphers and MACs, and strict key exchange
  (Terrapin).
- **CBOM:** `--cbom file.json` writes a CycloneDX 1.6 cryptographic bill of materials; add `--cbom-spec 1.7` for CycloneDX 1.7. It works with `scan`, `code`, `ike`, `dnssec`, `oidc` and `saml`. Nothing is written when nothing was assessed.
- **Discover:** `clarypt discover` lists a domain's TLS endpoints from DNS (A, MX, SRV)
  and Certificate Transparency. It connects to nothing.
- **Mail:** `clarypt mail` checks how other mail servers must deliver to a domain:
  MTA-STS (mode and which MX hosts it names), TLS-RPT, and DANE. DANE counts only
  when DNSSEC validates the MX, address and TLSA records, checked from the root.
  `--scan` also scans each MX host on port 25 and matches its certificates to the
  TLSA records.
- **HSTS:** `clarypt scan` on port 443 reads the Strict-Transport-Security header the
  way browsers do, including on a redirect.
- **DNSSEC:** `clarypt dnssec` lists the zone's key algorithms and sizes, the DS
  digests at the parent, and whether the chain validates from the root.
- **OpenID Connect:** `clarypt oidc` reads the discovery document and the published
  signing keys (JWKS). It flags private key material by member name and never keeps
  the values.
- **SAML:** `clarypt saml` reads the certificates in a metadata document, its signature
  algorithms and its validUntil date.
- **IKEv2:** `clarypt ike` sends IKE_SA_INIT offers over UDP and lists the encryption,
  PRF, integrity and Diffie-Hellman groups a VPN gateway accepts, and whether it
  takes ML-KEM as an additional key exchange (RFC 9370). It stops before
  authentication, so results are what the gateway selected.

- **Code:** `clarypt code` lists where Java, C#, Go, Python, JavaScript and
  TypeScript code calls algorithms to replace (RSA, ECDSA, ECDH, DH, DSA, MD5,
  SHA-1, DES, 3DES, RC4) and post-quantum ones (ML-KEM, ML-DSA, SLH-DSA), with file
  and line. C, C++, Rust, Ruby and PHP have a smaller set of rules for common MD5,
  SHA-1 and RSA calls, with ECDSA and 3DES in C and C++, Ed25519 in Rust and DSA in
  Ruby. It reads syntax trees with YAML rules in
  [crates/qs-code/rules](crates/qs-code/rules), so comments and strings that only
  mention a name do not count. Private keys pasted into code are reported by label
  and line; nothing from the key is kept. Files are read, never built or run, and
  `.gitignore`, hidden folders and dependency folders are skipped.
- **Dependencies:** `clarypt code` also reads lock files and manifests (npm, PyPI,
  Go, Cargo, Maven, Gradle, NuGet) for known cryptography libraries and runtimes.
  Each shows its version, whether it is shipped or used only for development or
  tests, whether the version came from a lock file or a manifest, and the first
  version with post-quantum algorithms. The list of libraries and its sources are
  in [crates/qs-code/src/deps.rs](crates/qs-code/src/deps.rs). `--fail` exits 1
  when anything needs replacing or upgrading.

A JWKS or SAML metadata shows which keys are published, not which one signs tokens
today, so every key is reported with active use unknown.

## Install

```bash
brew install implemit/tap/clarypt
```

Or download a build for Linux, macOS or Windows from
[Releases](https://github.com/Implemit/clarypt/releases). Each release has signed
checksums and build provenance; [docs/releasing.md](docs/releasing.md) shows how to
check them.

From crates.io, with Rust 1.90 or later:

```bash
cargo install --locked clarypt --features openssl
```

## Example

This is a scan of the legacy TLS server in [testbed/](testbed/):

```text
$ clarypt scan 172.30.77.11 --allow-range 172.30.77.0/24
172.30.77.11:443  172.30.77.11
  Versions      TLS 1.0
  Cipher suites 14 accepted
  Post-quantum  none
  Certificate   RSA-1024, signed sha1WithRSAEncryption, expires 2027-01-03

7 findings
  Critical  Broken cipher suites allowed
            TLS_DH_anon_WITH_AES_128_CBC_SHA, TLS_DH_anon_WITH_AES_256_CBC_SHA, ...
            Fix: Remove NULL, anonymous, export, RC4, DES, 3DES and IDEA suites.
  High      Certificate uses a weak key: RSA-1024
            CN=tls-legacy.testbed
            Fix: Reissue the certificate with ECDSA P-256 or RSA 2048 or larger.
  High      No post-quantum key exchange: TLS 1.3 is off
            Fix: Turn on TLS 1.3 and enable the X25519MLKEM768 group.
  ...
```

## How results are graded

Each result records how strong its evidence is:

| Evidence | Meaning |
|---|---|
| Offered | The server listed it. For SSH, the key exchange list says so. |
| Selected | The server picked it, for example in a TLS HelloRetryRequest. |
| Completed | A full handshake or key exchange finished with it alone. |

A post-quantum group shows as "completed" only after a full handshake that offered
that one group. clarypt uses rustls for this, and OpenSSL for groups rustls does not
have (built with `--features openssl`). A group neither engine can finish shows as
"selected, not confirmed", never as a pass.
[docs/scanner-capabilities.md](docs/scanner-capabilities.md) lists every group and SSH
key exchange method with the engine that can finish it, and what clarypt does not test.
Run `clarypt capabilities` for the same list.

Some findings are marked "track only": there is no fix yet, for example because public
certificate authorities do not issue ML-DSA certificates. They do not fail a scan.

## Use in CI

| Exit code | Meaning |
|---|---|
| 0 | Assessed. No finding at or above `--fail-on`. |
| 1 | A finding to fix now is at or above `--fail-on`. |
| 2 | Nothing was assessed, for example the server did not answer. |

```bash
clarypt scan example.com --fail-on high --json > clarypt.json
```

## Scanning rules

Scan only servers you own or have permission to test. By default clarypt connects only
to public internet addresses. Private ranges need `--allow-range`, and loopback,
link-local and cloud metadata addresses are always refused. clarypt pauses between
connections (`--pause-ms`, 50 by default).

## Crates

| Crate | What it does |
|---|---|
| `clarypt-core` | Algorithm, cipher suite, group and SSH registries; evidence and finding types |
| `clarypt-egress` | The only outbound network path: destination policy and address checks |
| `clarypt-tls` | TLS ClientHello prober, enumeration, certificates, STARTTLS, rustls and OpenSSL confirmation |
| `clarypt-net` | TLS, SSH, IKEv2, DNSSEC, OIDC and SAML checks, findings and CBOM output |
| `clarypt-code` | Cryptography used in source code, from ast-grep rule packs |
| `clarypt` | The command-line tool |

## Development

```bash
cargo test --workspace
docker compose -f testbed/compose.yml up -d --build --wait
CLARYPT_TESTBED=1 cargo test -p clarypt-net --features openssl --test testbed
```

Every parser of server bytes has a fuzz target in [fuzz/](fuzz/). See
[CONTRIBUTING.md](CONTRIBUTING.md).

## Clarypt Cloud

This repository is the open engine of Clarypt. The hosted service adds
scheduled scans, an agent for internal hosts, cloud and code scanning, fix tracking
and reports: https://clarypt.com

## Licence

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Security reports:
[SECURITY.md](SECURITY.md). Name and logo use: [TRADEMARKS.md](TRADEMARKS.md).
