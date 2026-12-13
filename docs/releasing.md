# Releasing clarypt

## Cut a release

1. Set `version` in the public workspace `Cargo.toml` and commit it to `main`.
   Check that CI passes and that the tag is unused, including earlier Qshift releases.
2. Tag the commit and push the tag:

   ```bash
   git tag -s v0.1.0 -m "clarypt 0.1.0"
   git push origin v0.1.0
   ```

3. The `release` workflow builds six archives, writes `SHA256SUMS`, signs it
   with Sigstore (keyless, GitHub OIDC), attests build provenance for every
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

To test the build without publishing, run the `release` workflow by hand
(Actions, release, Run workflow). It builds and packages but publishes nothing.

## Platforms

| Archive | Built on |
|---|---|
| `x86_64-unknown-linux-musl` | ubuntu-24.04 (static) |
| `aarch64-unknown-linux-musl` | ubuntu-24.04-arm (static) |
| `x86_64-apple-darwin` | macos-15 |
| `aarch64-apple-darwin` | macos-15 |
| `x86_64-pc-windows-msvc` | windows-2025 |
| `aarch64-pc-windows-msvc` | windows-11-arm |

Every build includes the OpenSSL engine (`--features openssl`, OpenSSL built
from source), so groups rustls cannot complete are still confirmed.

macOS binaries are not notarised until the Apple Developer ID is in place.
Homebrew installs run as normal; a browser download needs
`xattr -d com.apple.quarantine clarypt`.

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
