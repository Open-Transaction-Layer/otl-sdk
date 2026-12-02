---
"@open-transaction-layer/cli": patch
---

An option that takes a value now fails with an error when it is given without one, instead of being treated as absent. `trust remove --did <did> --type` with no types used to remove the whole issuer, and `--timeout` with no value used to use the default.
