---
'@open-transaction-layer/cli': patch
---

`otl resolve`, `otl validate` and `otl credential fetch` now find a DID given after a boolean flag such as `--json`, so `otl validate --json <did>` works the same as `otl validate <did> --json` instead of failing with `Missing required option --did`.
