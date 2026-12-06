# Correctness rules

The biggest product risk is false assurance: a report that looks credible but is wrong.
Every engine follows these rules. Where a rule is enforced in code, the location is given.

1. **Evidence is graded.** Offered, selected, completed, authenticated. A HelloRetryRequest
   naming a group is "selected", not support. `clarypt_core::EvidenceState`.
2. **A finding closes only on a comparable successful retest**: same asset, control and
   probe profile, with positive evidence of the fixed state. Unreachable, access denied,
   out of scope, retired and unsupported are coverage states, never fixes.
   `clarypt_core::decide_retest`.
3. **Coverage and confidence sit beside every score**, with the denominator and policy
   version. `clarypt_core::Coverage`.
4. **Every tested leg is identified**: protocol, hostname, IP, port, vantage and client
   profile. Legs are never merged. `clarypt_core::Leg`.
5. **Code and inventory findings carry provenance**, from source reference up to observed
   use. `clarypt_core::Provenance`.
6. **Policy profiles are versioned**, and each report freezes the rule-pack, policy and
   evidence versions it used.
7. **Compliance wording maps evidence; it never says "satisfies".**
8. **Every export carries provenance**: client, scope, exclusions, observation dates,
   report ID, assessor and policy version.
9. **Anything the scanner cannot test is "untested"**, never a pass.
   `clarypt_core::QuantumStatus::Unknown`.
