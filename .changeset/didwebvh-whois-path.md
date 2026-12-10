---
"@open-transaction-layer/cli": patch
"@open-transaction-layer/resolver": patch
---

Publish and resolve the implicit did:webvh WHOIS presentation at `/whois.vp` instead of `/.well-known/whois.vp` for hostname-only DIDs. Path-based DIDs still use `<did-path>/whois.vp`. Explicit service IDs in either form, `#whois` or `<did>#whois`, override the default. Republish existing presentations at the new location and update or remove any service entry that still points to the old location.
