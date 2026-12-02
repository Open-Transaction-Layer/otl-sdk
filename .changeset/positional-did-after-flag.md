---
'@open-transaction-layer/cli': patch
---

`otl resolve`, `otl validate` and `otl credential fetch` now accept the DID after a boolean flag such as `--json`, instead of failing with `Missing required option --did`.
