---
"@open-transaction-layer/credentials": minor
"@open-transaction-layer/cli": minor
---

Verification now honours the counterparty allow list that spec §6.1 describes. A credential whose subject is on the list is accepted without its issuer being trusted, while its proof, validity window, revocation status and the deny list are all still checked, and a DID on both lists is treated as denied. `TrustPerimeter` gains `disallowCounterparty`, `allowedCounterparties` and `deniedCounterparties`, and the command line gains `otl trust allow` and `otl trust unallow`, with `otl trust list` now showing the allowed and denied DIDs. Previously the list could be stored but nothing consulted it.
