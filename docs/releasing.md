# Releasing clarypt

## Cut a release

1. Set `version` in the public workspace `Cargo.toml` and commit it to `main`.
   When a command, an option or part of a crate's public interface goes away, raise
   the middle number, and set the same version where the `clarypt` crates name each
   other in `crates/*/Cargo.toml`.
   Check that CI passes and that the tag is unused, including earlier Qshift releases.
2. Tag the commit and push the tag:

   ```bash
   git tag -s v0.1.0 -m "clarypt 0.1.0"
   git push origin v0.1.0
   ```

3. The `release` workflow builds six archives, signs the two macOS programs and
   has Apple approve them ([macOS](#macos)), writes `SHA256SUMS`, signs it with
   Sigstore (keyless, GitHub OIDC), attests build provenance for every
   archive, adds a CycloneDX SBOM and publishes the GitHub release.
4. After the GitHub release, the `crates` job publishes the six crates to
   crates.io with trusted publishing. No token is stored: crates.io trusts
   `release.yml` in Implemit/clarypt running in the `crates-io` environment.
5. Update the Homebrew formula:

   ```bash
   gh workflow run update-formula.yml --repo Implemit/homebrew-tap
   ```

   It also runs once a day. It verifies the signature on `SHA256SUMS`
   before it writes any checksum into the formula.

To test without publishing, run the `release` workflow by hand on `main`
(Actions, release, Run workflow). It builds, signs the macOS programs and
packages, but publishes nothing.

## Platforms

| Archive | Built on |
|---|---|
| `x86_64-unknown-linux-musl` | ubuntu-24.04 (static) |
| `aarch64-unknown-linux-musl` | ubuntu-24.04-arm (static) |
| `x86_64-apple-darwin` | macos-15-intel |
| `aarch64-apple-darwin` | macos-15-intel (cross-compiled) |
| `x86_64-pc-windows-msvc` | windows-2025 |
| `aarch64-pc-windows-msvc` | windows-11-arm |

The workflow starts every program except the `aarch64-apple-darwin` one, which an Intel
Mac cannot run. Before you push a tag, run the workflow by hand, download that program
from the run and start it on an Apple silicon Mac:

```bash
gh run download RUN_ID --repo Implemit/clarypt --pattern '*-apple-darwin'
```

Every build includes the OpenSSL engine (`--features openssl`, OpenSSL built
from source), so groups rustls cannot complete are still confirmed.

## macOS

From 0.3.0, the macOS programs are signed by IMPLEMIT PTY
LTD (Team ID X9DAQ9YCC9) and approved by Apple (notarised). macOS asks Apple about
that online when it first starts a program that a browser downloaded. Two cases
still need `xattr -d com.apple.quarantine clarypt`, after
[checking the download](#verify-a-download): a Mac without internet access, and
version 0.2.2 or earlier. Homebrew installs run as normal.

The `sign-macos` job does the signing with `scripts/apple.sh`. It is a job of its
own, so nothing that runs during a build can reach the certificate. The release
stops when a secret is missing or Apple refuses a program; add the secret or fix
the cause, then re-run the failed job.

The job uses the GitHub environment `apple-signing`. Limit it to the `main` branch
and `v*` tags, and give it these secrets:

| Secret | What it holds |
|---|---|
| `APPLE_CERTIFICATE_P12` | A Developer ID Application certificate with its private key, as a `.p12` file in base64. Made with OpenSSL 3, it needs `-legacy`: macOS cannot read the newer format |
| `APPLE_CERTIFICATE_PASSWORD` | The password of that file |
| `APPLE_NOTARY_KEY` | The contents of an App Store Connect team key (`.p8`) with the Developer role |
| `APPLE_NOTARY_KEY_ID` | Its Key ID |
| `APPLE_NOTARY_ISSUER` | The Issuer ID shown above the team keys |

Use a certificate and a key made only for this, so that they can be withdrawn
without touching anything else. Replace the certificate before it ends. Programs
signed before then keep working.

## Verify a download

```bash
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/Implemit/clarypt/.github/workflows/release.yml@refs/tags/v0.1.0" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify clarypt-0.1.0-x86_64-unknown-linux-musl.tar.gz --repo Implemit/clarypt
```

## Still to add

- winget manifest (a pull request to microsoft/winget-pkgs per release).
- apt and rpm repositories.
- PyPI, npm and Docker Hub names.
