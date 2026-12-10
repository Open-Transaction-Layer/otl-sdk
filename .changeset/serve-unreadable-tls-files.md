---
'@open-transaction-layer/cli': patch
---

`otl serve` now reports a `--cert` or `--key` file that cannot be read as an error naming the option, the path and the reason, instead of printing a stack trace.
