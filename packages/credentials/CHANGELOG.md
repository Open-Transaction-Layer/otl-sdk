# @open-transaction-layer/credentials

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

- [#35](https://github.com/Open-Transaction-Layer/otl-sdk/pull/35) [`fda4b36`](https://github.com/Open-Transaction-Layer/otl-sdk/commit/fda4b36c51a8717efff589d8bbc395ea68720269) Thanks [@mfoyle-otl](https://github.com/mfoyle-otl)! - Verification now honours the counterparty allow list that spec §6.1 describes. A credential whose subject is on the list is accepted without its issuer being trusted, but only when the caller passes that subject as `expectedSubject` to show it was the party presenting the credential, which `verifyWhois` does, so a stranger cannot use an allowed DID to steer requests at an issuer of their choosing. Its proof, validity window, revocation status and the deny list are all still checked, and a DID on both lists is treated as denied. `TrustPerimeter` gains `disallowCounterparty`, `allowedCounterparties` and `deniedCounterparties`, and the command line gains `otl trust allow` and `otl trust unallow`, with `otl trust list` now showing the allowed and denied DIDs. Previously the list could be stored but nothing consulted it.

### Patch Changes

- Updated dependencies [[`69dfb0c`](https://github.com/Open-Transaction-Layer/otl-sdk/commit/69dfb0c8b804f9a5aeeaafcd551aafaafecc856d)]:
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
  - @open-transaction-layer/core@0.2.0
  - @open-transaction-layer/keys@0.2.0
