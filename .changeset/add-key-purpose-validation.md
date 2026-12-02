---
"@open-transaction-layer/cli": patch
---

`otl did add-key` now rejects a `--purpose` value that is not `authentication`, `assertionMethod` or `keyAgreement`, and an empty one, before it generates a key or updates the log. It previously accepted any value, exited 0 and added a verification method that was listed under no relationship.
