---
"@open-transaction-layer/core": minor
"@open-transaction-layer/resolver": minor
"@open-transaction-layer/cli": minor
---

did:webvh logs that declare witnesses are now validated, where before they were always refused as unverifiable.

`validateDidLog` in `@open-transaction-layer/core` takes the parsed `did-witness.json` as the new `witnessProofs` option and checks every entry against the witness threshold that governs it, following did:webvh 1.0 §Witnesses. While witnessing is active, an entry is governed by the list in effect before it, so a change to the witness list needs the old list's approval; an entry that switches witnessing on from `{}` is governed by its own new list. A proof for a later entry approves the earlier ones, but only proofs whose `versionId` appears in this log count, so a proof copied from another DID's witness file never does. A malformed `witness` parameter (a threshold that is zero, negative, fractional, a string or larger than the list, duplicate or non-Ed25519 witnesses) makes the entry invalid instead of turning witnessing off. The result reports a `witness` check per governed entry, showing which witnesses approved it, and lists proofs that were present but did not count. The new `witness.ts` exports the parser and checker for callers that hold the proofs themselves.

The witness file and the `witness` parameter are treated as hostile input, so the number of signature verifications spent on one file is capped, an invalid file is refused rather than partly checked, and text taken from either is quoted and escaped before it reaches an error message. `declaresWitnesses` reports whether a log needs a witness file at all.

`validateDid` in `@open-transaction-layer/resolver` fetches `did-witness.json` beside the log, through the same hardened transport, but only when the log declares witnesses. A 404 means no proofs, so the DID is invalid; any other failure rejects the resolution. `didWitnessUrl` is exported. A head is remembered only after the witness checks pass.

`otl validate <did>` in `@open-transaction-layer/cli` prints, per entry, how many of the required witnesses approved it and which are missing, and includes the same data in `--json` output.
