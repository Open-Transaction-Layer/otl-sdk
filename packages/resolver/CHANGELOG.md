# @open-transaction-layer/resolver

## 0.3.0

### Minor Changes

- [#3](https://github.com/Open-Transaction-Layer/otl-sdk/pull/3) [`b978517`](https://github.com/Open-Transaction-Layer/otl-sdk/commit/b9785172a9af030c370b8c5704b87a0b13e0df0e) Thanks [@otl-flaufenberg](https://github.com/otl-flaufenberg)! - Keys are chosen by verification relationship, never by fragment, as OTL Identity Layer Specification v0.7 §3.3 requires.

  **Breaking (`@open-transaction-layer/resolver`):** `verifyWhois` verifies a presentation against the key its proof names, and accepts it only if the holder's current `authentication` references that key. `PROVISIONAL_VP_KEY_FRAGMENT` and the `vpKeyFragment` option are removed, because a holder may sign with any of its `authentication` keys. The new `resolveRelationshipKeys` returns every key a relationship lists, after validating the log once.

  `@open-transaction-layer/credentials` rejects a credential whose `type` also contains `BitstringStatusListCredential`, and a status list whose `type` is not exactly `["VerifiableCredential", "BitstringStatusListCredential"]` (§5.2). Credentials and status lists are signed with the same `assertionMethod` keys, so the type is what keeps a signature for one from being accepted as the other (threat T-REV-05).

  **Breaking (`@open-transaction-layer/cli`):**

  - `did create` creates `#authentication-key` under `authentication` only. Before, it created `#assertion-key` under both `assertionMethod` and `authentication`. `--no-assertion-key` is renamed `--no-authentication-key`.
  - `did add-key` lists a signing key under `authentication` by default, not under `assertionMethod`.
  - `credential issue`, `issue-hosting`, `revoke` and `refresh-status` sign with a key the current document lists under `assertionMethod`. That is the most recently added issuance key, or the one chosen with the new `--key <fragment>`. So after a new key is added during a rotation, issuance moves to it.
  - `whois publish` signs with a key listed under `authentication`, the most recent by default or the one chosen with `--vp-key`, and refuses a key listed anywhere else. It no longer prints a provisional-key warning.
  - `encrypt --key` is optional. Without it, the first recipient `keyAgreement` key of a supported type (X25519 or P-256) is used.

- [#53](https://github.com/Open-Transaction-Layer/otl-sdk/pull/53) [`69dfb0c`](https://github.com/Open-Transaction-Layer/otl-sdk/commit/69dfb0c8b804f9a5aeeaafcd551aafaafecc856d) Thanks [@mfoyle-otl](https://github.com/mfoyle-otl)! - did:webvh logs that declare witnesses are now validated, where before they were always refused as unverifiable.

  `validateDidLog` in `@open-transaction-layer/core` takes the parsed `did-witness.json` as the new `witnessProofs` option and checks every entry against the witness threshold that governs it, following did:webvh 1.0 §Witnesses. While witnessing is active, an entry is governed by the list in effect before it, so a change to the witness list needs the old list's approval; an entry that switches witnessing on from `{}` is governed by its own new list. A proof for a later entry approves the earlier ones, but only proofs whose `versionId` appears in this log count, so a proof copied from another DID's witness file never does. A malformed `witness` parameter (a threshold that is zero, negative, fractional, a string or larger than the list, duplicate or non-Ed25519 witnesses) makes the entry invalid instead of turning witnessing off. The result reports a `witness` check per governed entry, showing which witnesses approved it, and lists proofs that were present but did not count. The new `witness.ts` exports the parser and checker for callers that hold the proofs themselves.

  The witness file and the `witness` parameter are treated as hostile input, so the number of signature verifications spent on one file is capped, an invalid file is refused rather than partly checked, and text taken from either is quoted and escaped before it reaches an error message. `declaresWitnesses` reports whether a log needs a witness file at all.

  `validateDid` in `@open-transaction-layer/resolver` fetches `did-witness.json` beside the log, through the same hardened transport, but only when the log declares witnesses. A 404 means no proofs, so the DID is invalid; any other failure rejects the resolution. `didWitnessUrl` is exported. A head is remembered only after the witness checks pass.

  `otl validate <did>` in `@open-transaction-layer/cli` prints, per entry, how many of the required witnesses approved it and which are missing, and includes the same data in `--json` output.

### Patch Changes

- [#51](https://github.com/Open-Transaction-Layer/otl-sdk/pull/51) [`cef6cdf`](https://github.com/Open-Transaction-Layer/otl-sdk/commit/cef6cdf0d1f41efe5f07c3eaf05763e294de0a40) Thanks [@otl-flaufenberg](https://github.com/otl-flaufenberg)! - Publish and resolve the implicit did:webvh WHOIS presentation at `/whois.vp` instead of `/.well-known/whois.vp` for hostname-only DIDs. Path-based DIDs still use `<did-path>/whois.vp`. Explicit service IDs in either form, `#whois` or `<did>#whois`, override the default. Republish existing presentations at the new location and update or remove any service entry that still points to the old location.
- Updated dependencies [[`b978517`](https://github.com/Open-Transaction-Layer/otl-sdk/commit/b9785172a9af030c370b8c5704b87a0b13e0df0e), [`fda4b36`](https://github.com/Open-Transaction-Layer/otl-sdk/commit/fda4b36c51a8717efff589d8bbc395ea68720269), [`69dfb0c`](https://github.com/Open-Transaction-Layer/otl-sdk/commit/69dfb0c8b804f9a5aeeaafcd551aafaafecc856d)]:
  - @open-transaction-layer/credentials@0.3.0
  - @open-transaction-layer/core@0.3.0
  - @open-transaction-layer/keys@0.3.0

## 0.2.0

### Minor Changes

- [`1746e50`](https://github.com/Open-Transaction-Layer/otl-sdk/commit/1746e50fd933e570f48efffff8a20e91b81162bf) Thanks [@mfoyle-otl](https://github.com/mfoyle-otl)! - First public release of the OTL Identity layer SDK and command line tool, implementing the OTL Identity Layer Technical Specification v0.6.

  The SDK issues and verifies the `OtlLeiCredential` and `OtlHostingCredential` types and validates `did:webvh` logs, including the pre-rotation commitments that bind each key update to the keys announced before it. It detects a forked or rolled-back DID log through `DidHeadMemory` in `@open-transaction-layer/resolver`, and it caps a decoded status list at 64 times the specification's minimum size so that a small hostile payload cannot exhaust a verifier's memory. `@open-transaction-layer/jwe` provides a JWE Compact envelope using ECDH-ES and A256GCM, which is provisional because the specification defines key-agreement key types but no encryption envelope.

  Verification is strict by default. Presentations are signed and verified with `proofPurpose: "authentication"` as the specification requires, a proof whose `expires` has passed or is not a date-time is rejected, and JCS canonicalization refuses input that is not valid I-JSON. The resolver refuses to fetch from a loopback, link-local, private or otherwise non-public address, and it checks the address a name actually resolves to and connects to the address it checked. Pass `blockPrivateAddresses: false` to the resolver functions, or `--allow-private-addresses` on the command line, to reach `localhost` during development.

  `@open-transaction-layer/credentials` exports `OTL_IDENTITY_CONTEXT`, which is `https://www.otl.network/contexts/identity/v1`, and the bundled context keeps every `OtlLeiCredential` field in RDF as well as in expansion and defines the terms of `OtlHostingCredential`. Credentials carry `credentials/v2` alone until the published URL resolves.

  The command line tool adds `otl credential refresh-status`, which re-signs a status list before its 1-hour validity runs out, and `otl credential status-list` shows when the list expires. `otl credential fetch` exits with code 2 when the presentation or any recognised credential fails validation, and `otl verify` accepts only a key listed under `assertionMethod`, or under `authentication` when `--relationship authentication` is given.

  The packages are versioned together and released together, so an SDK version can be matched against a specification version without consulting a table. The version is below 1.0, so no stability promise is made about any interface.

  `@open-transaction-layer/keys-dev` and `@open-transaction-layer/cli` are explicitly not production-ready, because both hold private key material. A production deployment implements `KeyProvider` from `@open-transaction-layer/keys` against a KMS, an HSM or a Key Vault, and validates that implementation with the conformance kit at `@open-transaction-layer/keys/conformance`.

### Patch Changes

- Updated dependencies [[`1746e50`](https://github.com/Open-Transaction-Layer/otl-sdk/commit/1746e50fd933e570f48efffff8a20e91b81162bf)]:
  - @open-transaction-layer/credentials@0.2.0
  - @open-transaction-layer/core@0.2.0
  - @open-transaction-layer/keys@0.2.0
