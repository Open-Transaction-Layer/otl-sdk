---
"@open-transaction-layer/cli": patch
---

An option that takes a value now fails with an error when it is given with no value, where it was previously treated as absent. This matters most for `trust remove --did <did> --type` with no types, which used to remove the whole issuer, and for `--timeout`, which used to fall back to the default.
