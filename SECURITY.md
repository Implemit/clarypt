# Security policy

## Reporting a vulnerability

Email security@implemit.com with a description, steps to reproduce and the affected
version or commit. Do not open a public issue.

We reply within 2 business days and aim to fix confirmed issues within these times:

| Severity | Fix within |
|---|---|
| Critical | 48 hours |
| High | 7 days |
| Medium | 30 days |
| Low | 90 days |

## Safe harbour

We will not take legal action against research that follows this policy: test only
systems you own or have permission to test, and give us reasonable time to fix before
you publish.

## What counts

- A server that can crash clarypt, hang it past its time limits or make it use
  unbounded memory.
- A way to make clarypt connect to an address its policy refuses, such as loopback or
  cloud metadata addresses.
- A result that reports a weakness as fixed, or a group as completed, when it is not.
