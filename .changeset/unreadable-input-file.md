---
'@open-transaction-layer/cli': patch
---

`otl did add-service --file` and `otl credential add --file` now report a file that cannot be read as such, naming the path and the reason, instead of saying it is not valid JSON.
