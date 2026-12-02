---
'@open-transaction-layer/cli': patch
---

`otl sign`, `verify`, `encrypt` and `decrypt` now report a `--file` that cannot be read as an error naming the path and the reason, instead of printing a stack trace.
