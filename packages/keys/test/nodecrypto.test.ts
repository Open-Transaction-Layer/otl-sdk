/**
 * Edge cases for the node:crypto binding: malformed JWK output, short and
 * oversized coordinates, the signing and agreement curve restrictions, and
 * PKCS#8 round trips.
 *
 * Node always exports well-formed coordinates for real keys, so the branches
 * that refuse malformed coordinates are reached through a stub public key
 * whose `export()` returns the malformed JWK directly. The stub is typed as a
 * KeyObject only at the boundary, so the code under test sees exactly what
 * `publicKeyFrom` would receive from a misbehaving backend.
 */

import assert from 'node:assert/strict';
import { type KeyObject } from 'node:crypto';
import { describe, it } from 'node:test';
import { InvalidKeyError, UnsupportedOperationError } from '../src/errors.ts';
import {
  deriveSharedSecretWith,
  exportPkcs8,
  generateKeyObject,
  importPkcs8,
  importPublicKey,
  publicKeyFrom,
  signWith,
  verifyWith,
} from '../src/nodecrypto.ts';
import type { PublicKey } from '../src/types.ts';

const b64u = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64url');

/** A key object that exports exactly `jwk` and nothing else. */
function stubPublicKey(jwk: Record<string, string>): KeyObject {
  return { type: 'public', export: () => jwk } as unknown as KeyObject;
}

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');

describe('generateKeyObject', () => {
  it('produces the expected node key type for every curve', () => {
    const ed = generateKeyObject('Ed25519');
    assert.equal(ed.privateKey.asymmetricKeyType, 'ed25519');
    assert.equal(ed.publicKey.type, 'public');

    const x = generateKeyObject('X25519');
    assert.equal(x.privateKey.asymmetricKeyType, 'x25519');

    const p = generateKeyObject('P-256');
    assert.equal(p.privateKey.asymmetricKeyType, 'ec');
    assert.deepEqual(p.privateKey.asymmetricKeyDetails, { namedCurve: 'prime256v1' });
  });
});

describe('publicKeyFrom', () => {
  it('returns the same canonical bytes whether handed the private or the public half', () => {
    for (const curve of ['Ed25519', 'X25519', 'P-256'] as const) {
      const { privateKey, publicKey } = generateKeyObject(curve);
      assert.equal(
        hex(publicKeyFrom(privateKey, curve).bytes),
        hex(publicKeyFrom(publicKey, curve).bytes),
        `${curve} private and public halves must agree`,
      );
    }
  });

  it('left-pads short P-256 coordinates to 32 bytes each', () => {
    const x = Uint8Array.from({ length: 31 }, (_, i) => i + 1);
    const y = Uint8Array.from({ length: 31 }, (_, i) => i + 101);
    const key = publicKeyFrom(stubPublicKey({ x: b64u(x), y: b64u(y) }), 'P-256');

    assert.equal(key.curve, 'P-256');
    assert.equal(key.bytes.length, 65);
    assert.equal(key.bytes[0], 0x04);
    assert.equal(key.bytes[1], 0x00, 'x is left-padded with a zero byte');
    assert.equal(hex(key.bytes.slice(2, 33)), hex(x));
    assert.equal(key.bytes[33], 0x00, 'y is left-padded with a zero byte');
    assert.equal(hex(key.bytes.slice(34, 65)), hex(y));
  });

  it('rejects a P-256 coordinate longer than 32 bytes', () => {
    const tooLong = new Uint8Array(33).fill(7);
    const y = new Uint8Array(32).fill(8);
    assert.throws(
      () => publicKeyFrom(stubPublicKey({ x: b64u(tooLong), y: b64u(y) }), 'P-256'),
      (error: unknown) =>
        error instanceof InvalidKeyError && /Coordinate longer than 32 bytes \(33\)/.test(error.message),
    );
  });

  it('rejects a key object with no public coordinate', () => {
    assert.throws(
      () => publicKeyFrom(stubPublicKey({}), 'Ed25519'),
      (error: unknown) => error instanceof InvalidKeyError && /has no public coordinate/.test(error.message),
    );
    assert.throws(
      () => publicKeyFrom(stubPublicKey({ x: '' }), 'X25519'),
      (error: unknown) => error instanceof InvalidKeyError && /has no public coordinate/.test(error.message),
    );
  });

  it('rejects a P-256 key object with no y coordinate', () => {
    const x = b64u(new Uint8Array(32).fill(3));
    for (const jwk of [{ x }, { x, y: '' }]) {
      assert.throws(
        () => publicKeyFrom(stubPublicKey(jwk), 'P-256'),
        (error: unknown) => error instanceof InvalidKeyError && /no y coordinate/.test(error.message),
      );
    }
  });

  it('rejects an Ed25519 or X25519 coordinate of the wrong length', () => {
    assert.throws(
      () => publicKeyFrom(stubPublicKey({ x: b64u(new Uint8Array(31)) }), 'Ed25519'),
      (error: unknown) =>
        error instanceof InvalidKeyError && /Expected 32 bytes for Ed25519, got 31/.test(error.message),
    );
  });
});

describe('importPublicKey', () => {
  it('rejects a key whose byte length does not match its curve', () => {
    const cases: PublicKey[] = [
      { curve: 'Ed25519', bytes: new Uint8Array(31) },
      { curve: 'X25519', bytes: new Uint8Array(33) },
      { curve: 'P-256', bytes: new Uint8Array(64) },
      { curve: 'P-256', bytes: new Uint8Array(33) },
    ];
    for (const key of cases) {
      assert.throws(
        () => importPublicKey(key),
        InvalidKeyError,
        `${key.curve} with ${key.bytes.length} bytes`,
      );
    }
  });

  it('rejects a P-256 key that is not SEC1 uncompressed', () => {
    const compressedShape = new Uint8Array(65).fill(0x11);
    compressedShape[0] = 0x02;
    assert.throws(
      () => importPublicKey({ curve: 'P-256', bytes: compressedShape }),
      (error: unknown) => error instanceof InvalidKeyError && /leading 0x04/.test(error.message),
    );
  });

  it('imports each curve so that it verifies a signature made by the matching private key', () => {
    const message = new TextEncoder().encode('import round trip');
    for (const curve of ['Ed25519', 'P-256'] as const) {
      const { privateKey, publicKey } = generateKeyObject(curve);
      const raw = publicKeyFrom(publicKey, curve);
      const imported = importPublicKey(raw);
      assert.equal(imported.type, 'public');
      assert.equal(verifyWith(raw, message, signWith(privateKey, curve, message)), true);
    }
  });
});

describe('signWith and verifyWith', () => {
  const message = new TextEncoder().encode('the message to sign');

  it('produces 64-byte raw signatures for Ed25519 and P-256', () => {
    for (const curve of ['Ed25519', 'P-256'] as const) {
      const { privateKey } = generateKeyObject(curve);
      assert.equal(signWith(privateKey, curve, message).length, 64, `${curve} must be raw r||s or R||S`);
    }
  });

  it('verifies a fresh signature and rejects a tampered message or signature', () => {
    for (const curve of ['Ed25519', 'P-256'] as const) {
      const { privateKey, publicKey } = generateKeyObject(curve);
      const key = publicKeyFrom(publicKey, curve);
      const signature = signWith(privateKey, curve, message);

      assert.equal(verifyWith(key, message, signature), true, `${curve} signature must verify`);

      const otherMessage = new TextEncoder().encode('a different message');
      assert.equal(
        verifyWith(key, otherMessage, signature),
        false,
        `${curve} must not verify another message`,
      );

      const flipped = Uint8Array.from(signature);
      flipped[10] = (flipped[10] ?? 0) ^ 0x01;
      assert.equal(verifyWith(key, message, flipped), false, `${curve} must not verify a flipped bit`);
    }
  });

  it('returns false, rather than throwing, for a signature of the wrong length', () => {
    const { publicKey } = generateKeyObject('Ed25519');
    const key = publicKeyFrom(publicKey, 'Ed25519');
    assert.equal(verifyWith(key, message, new Uint8Array(63)), false);
  });

  it('refuses a DER-encoded P-256 signature, which is not the raw form the layer uses', () => {
    // A DER ECDSA signature is 70 to 72 bytes. The verifier is pinned to
    // IEEE P1363, so a DER signature must be rejected rather than accepted.
    const { privateKey, publicKey } = generateKeyObject('P-256');
    const key = publicKeyFrom(publicKey, 'P-256');
    const der = Uint8Array.from(
      // Hand-built DER: SEQUENCE { INTEGER r, INTEGER s } with r = s = 1.
      [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
    );
    assert.equal(verifyWith(key, message, der), false);
    assert.equal(signWith(privateKey, 'P-256', message).length, 64);
  });

  it('refuses to sign with X25519, which is a key-agreement curve only', () => {
    const { privateKey } = generateKeyObject('X25519');
    assert.throws(
      () => signWith(privateKey, 'X25519', message),
      (error: unknown) => error instanceof UnsupportedOperationError && /cannot sign/.test(error.message),
    );
  });

  it('refuses to verify under X25519, which is a key-agreement curve only', () => {
    const { publicKey } = generateKeyObject('X25519');
    const key = publicKeyFrom(publicKey, 'X25519');
    assert.throws(
      () => verifyWith(key, message, new Uint8Array(64)),
      (error: unknown) =>
        error instanceof UnsupportedOperationError && /cannot verify signatures/.test(error.message),
    );
  });
});

describe('deriveSharedSecretWith', () => {
  it('agrees the same secret from either side for X25519 and P-256', () => {
    for (const curve of ['X25519', 'P-256'] as const) {
      const alice = generateKeyObject(curve);
      const bob = generateKeyObject(curve);
      const aliceSecret = deriveSharedSecretWith(
        alice.privateKey,
        curve,
        publicKeyFrom(bob.publicKey, curve),
      );
      const bobSecret = deriveSharedSecretWith(bob.privateKey, curve, publicKeyFrom(alice.publicKey, curve));
      assert.equal(aliceSecret.length, 32, `${curve} shared secret is 32 bytes`);
      assert.equal(hex(aliceSecret), hex(bobSecret));
    }
  });

  it('refuses a peer key on a different curve', () => {
    const local = generateKeyObject('X25519');
    const peer = publicKeyFrom(generateKeyObject('P-256').publicKey, 'P-256');
    assert.throws(
      () => deriveSharedSecretWith(local.privateKey, 'X25519', peer),
      (error: unknown) => error instanceof UnsupportedOperationError && /matching curves/.test(error.message),
    );
  });

  it('refuses Ed25519 even when both sides are Ed25519, because it is a signing curve', () => {
    const local = generateKeyObject('Ed25519');
    const peer = publicKeyFrom(generateKeyObject('Ed25519').publicKey, 'Ed25519');
    assert.throws(
      () => deriveSharedSecretWith(local.privateKey, 'Ed25519', peer),
      (error: unknown) => error instanceof UnsupportedOperationError && /use X25519/.test(error.message),
    );
  });
});

describe('PKCS#8 export and import', () => {
  it('round-trips every curve back to the same public key', () => {
    for (const curve of ['Ed25519', 'X25519', 'P-256'] as const) {
      const { privateKey, publicKey } = generateKeyObject(curve);
      const der = exportPkcs8(privateKey);
      assert.ok(der.length > 0);
      const reimported = importPkcs8(der);
      assert.equal(reimported.type, 'private');
      assert.equal(
        hex(publicKeyFrom(reimported, curve).bytes),
        hex(publicKeyFrom(publicKey, curve).bytes),
        `${curve} PKCS#8 round trip`,
      );
    }
  });

  it('exports PKCS#8 DER beginning with a SEQUENCE tag', () => {
    const { privateKey } = generateKeyObject('Ed25519');
    assert.equal(exportPkcs8(privateKey)[0], 0x30);
  });
});
