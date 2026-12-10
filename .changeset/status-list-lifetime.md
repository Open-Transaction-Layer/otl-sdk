---
"@open-transaction-layer/cli": minor
---

The command line now takes `--list-lifetime` on `credential issue`, `credential issue-hosting`, `credential revoke` and `credential refresh-status`, so an issuer can sign status lists for between 5 minutes and 24 hours instead of always 1 hour. The default stays at 1 hour because the lifetime is how long a copy of the list taken before a revocation can be replayed, and the 24 hour limit is the age at which a verifier rejects a list by default.
