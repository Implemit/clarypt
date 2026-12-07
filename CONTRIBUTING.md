# Contributing

Bug reports, test cases and pull requests are welcome.

## Before you start

- Open an issue first for anything larger than a small fix, so we can agree on the
  approach.
- Security issues go to security@implemit.com, not to issues. See SECURITY.md.
- Pull requests need a signed contributor licence agreement with Implemit Pty Ltd.
  We send it to you before we merge your first pull request.

## Rules for code

- No `unsafe` code.
- Every outbound connection goes through `clarypt-egress`.
- Every parser of bytes from a server has hard size limits and a fuzz target.
- Tests return `Result` and do not use `unwrap` or `expect`.
- A result must never claim more than its evidence shows. See
  [docs/principles.md](docs/principles.md).

## Checks

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
docker compose -f testbed/compose.yml up -d --build --wait
CLARYPT_TESTBED=1 cargo test -p clarypt-net --features openssl --test testbed
```

## How changes land

This repository is published from Implemit's main repository. A merged pull request
is applied there and comes back here with the next sync, with credit in the commit.
