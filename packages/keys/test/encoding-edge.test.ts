/**
 * Malformed and boundary inputs for the encoding layer: bad base58 and
 * multibase prefixes, multicodec mismatches, wrong key lengths, off-curve
 * P-256 points and truncated or padded multikeys.
 */

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  base58btcDecode,
  base58btcEncode,
  bytesEqual,
  compressP256,
  decompressP256,
  fromMultibaseBase58,
  fromMultibaseBase64url,
  fromPublicKeyJwk,
  fromPublicKeyMultibase,
  toMultibaseBase58,
  toMultibaseBase64url,
  toPublicKeyJwk,
  toPublicKeyMultibase,
} from '../src/encoding.ts';
import { InvalidKeyError } from '../src/errors.ts';
import { generateKeyObject, publicKeyFrom } from '../src/nodecrypto.ts';
import type { Curve, PublicKey } from '../src/types.ts';

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');
const fromHex = (text: string): Uint8Array => Uint8Array.from(Buffer.from(text, 'hex'));

const publicKeyOf = (curve: Curve): PublicKey => publicKeyFrom(generateKeyObject(curve).publicKey, curve);

/** A P-256 point with a 0x04 prefix but coordinates that are not on the curve. */
const OFF_CURVE_UNCOMPRESSED = Uint8Array.from([0x04, ...new Uint8Array(64).fill(0x01)]);

/** Build a multikey from a varint prefix and a payload, bypassing the encoder under test. */
const multikeyFrom = (prefix: readonly number[], payload: Uint8Array): string =>
  toMultibaseBase58(Uint8Array.from([...prefix, ...payload]));

const ED25519_PREFIX = [0xed, 0x01];
const P256_PREFIX = [0x80, 0x24];

describe('base58btc edge cases', () => {
  it('decodes a lone "1" to a single zero byte', () => {
    assert.equal(hex(base58btcDecode('1')), '00');
    assert.equal(hex(base58btcDecode('11')), '0000');
  });

  it('keeps leading zero bytes ahead of the digits that follow them', () => {
    // '1' is a leading zero byte; 'z' is digit 57, i.e. 0x39.
    assert.equal(hex(base58btcDecode('1z')), '0039');
    assert.equal(base58btcEncode(fromHex('0039')), '1z');
  });

  it('encodes the empty array to the empty string and back', () => {
    assert.equal(base58btcEncode(new Uint8Array(0)), '');
    assert.equal(base58btcDecode('').length, 0);
  });

  it('round-trips all-0xff and all-0x00 inputs of several lengths', () => {
    for (const length of [1, 2, 31, 32, 33, 64]) {
      const ones = new Uint8Array(length).fill(0xff);
      assert.ok(bytesEqual(base58btcDecode(base58btcEncode(ones)), ones), `0xff x ${length}`);
      const zeros = new Uint8Array(length);
      assert.equal(base58btcEncode(zeros), '1'.repeat(length), `0x00 x ${length} encodes as all '1'`);
      assert.ok(bytesEqual(base58btcDecode(base58btcEncode(zeros)), zeros));
    }
  });

  it('rejects each character that is not in the alphabet, naming its position', () => {
    // 0, O, I and l are excluded; so are punctuation, whitespace and non-ASCII.
    for (const bad of ['0', 'O', 'I', 'l', '+', '/', '-', '_', ' ', '\n', 'é']) {
      assert.throws(
        () => base58btcDecode(`a${bad}b`),
        (error: unknown) =>
          error instanceof InvalidKeyError &&
          error.message === `Invalid base58btc character "${bad}" at index 1`,
        `character ${JSON.stringify(bad)}`,
      );
    }
  });
});

describe('multibase base58btc', () => {
  it('prefixes the encoding with "z"', () => {
    assert.equal(toMultibaseBase58(fromHex('61')), 'z2g');
  });

  it('decodes "z" alone to an empty byte array', () => {
    assert.equal(fromMultibaseBase58('z').length, 0);
  });

  it('rejects a missing or wrong multibase prefix', () => {
    for (const text of ['', '2g', 'Z2g', 'u2g', 'm2g']) {
      assert.throws(
        () => fromMultibaseBase58(text),
        (error: unknown) =>
          error instanceof InvalidKeyError &&
          /Expected a multibase base58btc string starting with "z"/.test(error.message),
        `input ${JSON.stringify(text)}`,
      );
    }
  });

  it('propagates alphabet errors from the body of a z-prefixed string', () => {
    assert.throws(() => fromMultibaseBase58('z0OIl'), InvalidKeyError);
  });
});

describe('multibase base64url', () => {
  it('encodes the empty array as a bare "u" and decodes it back', () => {
    assert.equal(toMultibaseBase64url(new Uint8Array(0)), 'u');
    assert.equal(fromMultibaseBase64url('u').length, 0);
  });

  it('rejects a standard-base64 prefix and a base58 prefix', () => {
    for (const text of ['', 'U' + 'AAAA', 'zAAAA']) {
      assert.throws(
        () => fromMultibaseBase64url(text),
        (error: unknown) =>
          error instanceof InvalidKeyError &&
          /Expected a multibase base64url string starting with "u"/.test(error.message),
        `input ${JSON.stringify(text)}`,
      );
    }
  });
});

describe('P-256 point compression edge cases', () => {
  it('chooses 0x02 or 0x03 from the parity of y', () => {
    for (let i = 0; i < 8; i++) {
      const point = publicKeyOf('P-256').bytes;
      const yLast = point[64] ?? 0;
      const compressed = compressP256(point);
      assert.equal(compressed[0], yLast % 2 === 0 ? 0x02 : 0x03, 'prefix must follow the parity of y');
    }
  });

  it('rejects an uncompressed point of the wrong length or leading byte', () => {
    const cases: Uint8Array[] = [
      Uint8Array.from([0x04]),
      new Uint8Array(64).fill(0x04),
      new Uint8Array(66).fill(0x04),
      new Uint8Array(65).fill(0x02),
    ];
    for (const bytes of cases) {
      assert.throws(
        () => compressP256(bytes),
        InvalidKeyError,
        `length ${bytes.length}, lead ${bytes[0] ?? -1}`,
      );
    }
  });

  it('rejects a 65-byte 0x04 point that is not on the curve, preserving the cause', () => {
    assert.throws(
      () => compressP256(OFF_CURVE_UNCOMPRESSED),
      (error: unknown) =>
        error instanceof InvalidKeyError &&
        error.message === 'Not a valid point on the P-256 curve' &&
        error.cause !== undefined,
    );
  });

  it('rejects a compressed point of the wrong length or leading byte', () => {
    const cases: Uint8Array[] = [
      new Uint8Array(32).fill(0x02),
      new Uint8Array(34).fill(0x02),
      Uint8Array.from([0x04, ...new Uint8Array(32).fill(0x01)]),
      Uint8Array.from([0x00, ...new Uint8Array(32).fill(0x01)]),
    ];
    for (const bytes of cases) {
      assert.throws(
        () => decompressP256(bytes),
        InvalidKeyError,
        `length ${bytes.length}, lead ${bytes[0] ?? -1}`,
      );
    }
  });

  it('rejects a compressed x that has no matching point on the curve', () => {
    // x = 1 has no y on P-256, so decompression must fail rather than invent one.
    const compressed = Uint8Array.from([0x02, ...new Uint8Array(31), 0x01]);
    assert.throws(
      () => decompressP256(compressed),
      (error: unknown) =>
        error instanceof InvalidKeyError &&
        error.message === 'Not a valid point on the P-256 curve' &&
        error.cause !== undefined,
    );
  });
});

describe('fromPublicKeyMultibase edge cases', () => {
  it('rejects a multikey too short to hold any multicodec prefix', () => {
    // '2' is the single byte 0x01, shorter than every two-byte prefix.
    for (const text of ['z', 'z2']) {
      assert.throws(
        () => fromPublicKeyMultibase(text),
        (error: unknown) =>
          error instanceof InvalidKeyError && /Unrecognized multicodec prefix/.test(error.message),
        `input ${text}`,
      );
    }
  });

  it('rejects an Ed25519 multikey whose payload is longer than 32 bytes', () => {
    const multibase = multikeyFrom(ED25519_PREFIX, new Uint8Array(33).fill(0x07));
    assert.throws(
      () => fromPublicKeyMultibase(multibase),
      (error: unknown) =>
        error instanceof InvalidKeyError &&
        /declares Ed25519 but carries 33 bytes; expected 32/.test(error.message),
    );
  });

  it('rejects an Ed25519 multikey whose payload is truncated', () => {
    const multibase = multikeyFrom(ED25519_PREFIX, new Uint8Array(31).fill(0x07));
    assert.throws(() => fromPublicKeyMultibase(multibase), InvalidKeyError);
  });

  it('rejects a P-256 multikey whose compressed payload is the wrong length', () => {
    const multibase = multikeyFrom(P256_PREFIX, new Uint8Array(32).fill(0x02));
    assert.throws(
      () => fromPublicKeyMultibase(multibase),
      (error: unknown) =>
        error instanceof InvalidKeyError && /Expected a 33-byte compressed/.test(error.message),
    );
  });

  it('rejects a P-256 multikey whose compressed point is off the curve', () => {
    const multibase = multikeyFrom(P256_PREFIX, Uint8Array.from([0x02, ...new Uint8Array(31), 0x01]));
    assert.throws(
      () => fromPublicKeyMultibase(multibase),
      (error: unknown) =>
        error instanceof InvalidKeyError && error.message === 'Not a valid point on the P-256 curve',
    );
  });

  it('rejects an unknown multicodec prefix with a clear message', () => {
    // secp256k1 multicodec is 0xe7 0x01; not one of the three OTL curves.
    const multibase = multikeyFrom([0xe7, 0x01], new Uint8Array(33).fill(0x02));
    assert.throws(
      () => fromPublicKeyMultibase(multibase),
      (error: unknown) =>
        error instanceof InvalidKeyError &&
        /Unrecognized multicodec prefix; not an Ed25519, X25519 or P-256 Multikey/.test(error.message),
    );
  });

  it('rejects a multikey that is not base58btc at all', () => {
    assert.throws(() => fromPublicKeyMultibase('u' + 'AQ'), InvalidKeyError);
  });

  it('decodes a hand-built Ed25519 multikey to the raw key bytes', () => {
    const raw = new Uint8Array(32).fill(0x2a);
    const key = fromPublicKeyMultibase(multikeyFrom(ED25519_PREFIX, raw));
    assert.equal(key.curve, 'Ed25519');
    assert.equal(hex(key.bytes), hex(raw));
  });

  it('checks the payload length against the curve that the prefix names', () => {
    // A 32-byte X25519 payload is valid; a 31-byte one under the same prefix is not.
    const ok = fromPublicKeyMultibase(multikeyFrom([0xec, 0x01], new Uint8Array(32).fill(0x11)));
    assert.equal(ok.curve, 'X25519');
    assert.throws(
      () => fromPublicKeyMultibase(multikeyFrom([0xec, 0x01], new Uint8Array(31))),
      InvalidKeyError,
    );
  });
});

describe('toPublicKeyMultibase edge cases', () => {
  it('refuses a P-256 key that is not a valid curve point', () => {
    assert.throws(
      () => toPublicKeyMultibase({ curve: 'P-256', bytes: OFF_CURVE_UNCOMPRESSED }),
      InvalidKeyError,
    );
  });

  it('round-trips the same key through multikey and back, for every curve', () => {
    for (const curve of ['Ed25519', 'X25519', 'P-256'] as const) {
      const key = publicKeyOf(curve);
      const again = fromPublicKeyMultibase(toPublicKeyMultibase(key));
      assert.equal(again.curve, curve);
      assert.equal(hex(again.bytes), hex(key.bytes));
    }
  });
});

describe('JWK encoding', () => {
  it('renders an Ed25519 key as an OKP JWK', () => {
    const key = publicKeyOf('Ed25519');
    const jwk = toPublicKeyJwk(key);
    assert.deepEqual(Object.keys(jwk).sort(), ['crv', 'kty', 'x']);
    assert.equal(jwk['kty'], 'OKP');
    assert.equal(jwk['crv'], 'Ed25519');
    assert.equal(hex(Buffer.from(jwk['x'] ?? '', 'base64url')), hex(key.bytes));
  });

  it('renders an X25519 key as an OKP JWK', () => {
    const jwk = toPublicKeyJwk(publicKeyOf('X25519'));
    assert.equal(jwk['kty'], 'OKP');
    assert.equal(jwk['crv'], 'X25519');
  });

  it('splits a P-256 key into its x and y coordinates', () => {
    const key = publicKeyOf('P-256');
    const jwk = toPublicKeyJwk(key);
    assert.equal(jwk['kty'], 'EC');
    assert.equal(hex(Buffer.from(jwk['x'] ?? '', 'base64url')), hex(key.bytes.slice(1, 33)));
    assert.equal(hex(Buffer.from(jwk['y'] ?? '', 'base64url')), hex(key.bytes.slice(33, 65)));
  });

  it('refuses a P-256 key that is compressed or has the wrong length', () => {
    const cases: Uint8Array[] = [
      new Uint8Array(33).fill(0x02),
      Uint8Array.from([0x02, ...new Uint8Array(64)]),
    ];
    for (const bytes of cases) {
      assert.throws(
        () => toPublicKeyJwk({ curve: 'P-256', bytes }),
        (error: unknown) => error instanceof InvalidKeyError && /SEC1 uncompressed/.test(error.message),
        `length ${bytes.length}`,
      );
    }
  });

  it('round-trips every curve through fromPublicKeyJwk', () => {
    for (const curve of ['Ed25519', 'X25519', 'P-256'] as const) {
      const key = publicKeyOf(curve);
      const back = fromPublicKeyJwk(toPublicKeyJwk(key));
      assert.equal(back.curve, curve);
      assert.equal(hex(back.bytes), hex(key.bytes));
    }
  });

  it('refuses a JWK coordinate that is not a string', () => {
    assert.throws(
      () => fromPublicKeyJwk({ crv: 'Ed25519', x: 42 }),
      (error: unknown) => error instanceof InvalidKeyError && /must be a string/.test(error.message),
    );
    assert.throws(
      () => fromPublicKeyJwk({ crv: 'P-256', x: 'AA', y: null }),
      (error: unknown) => error instanceof InvalidKeyError && /must be a string/.test(error.message),
    );
  });

  it('refuses P-256 coordinates that are not 32 bytes each', () => {
    const thirtyTwo = Buffer.alloc(32, 1).toString('base64url');
    const thirty = Buffer.alloc(30, 1).toString('base64url');
    assert.throws(
      () => fromPublicKeyJwk({ crv: 'P-256', x: thirty, y: thirtyTwo }),
      (error: unknown) => error instanceof InvalidKeyError && /must each be 32 bytes/.test(error.message),
    );
  });

  it('refuses an Ed25519 or X25519 coordinate that is not 32 bytes', () => {
    assert.throws(
      () => fromPublicKeyJwk({ crv: 'Ed25519', x: Buffer.alloc(31).toString('base64url') }),
      (error: unknown) =>
        error instanceof InvalidKeyError && /Ed25519 JWK coordinate must be 32 bytes/.test(error.message),
    );
    assert.throws(
      () => fromPublicKeyJwk({ crv: 'X25519', x: Buffer.alloc(33).toString('base64url') }),
      (error: unknown) =>
        error instanceof InvalidKeyError && /X25519 JWK coordinate must be 32 bytes/.test(error.message),
    );
  });

  it('refuses an unsupported or missing curve', () => {
    assert.throws(
      () => fromPublicKeyJwk({ crv: 'secp256k1', x: 'AA' }),
      (error: unknown) =>
        error instanceof InvalidKeyError && /Unsupported JWK curve "secp256k1"/.test(error.message),
    );
    assert.throws(
      () => fromPublicKeyJwk({ x: 'AA' }),
      (error: unknown) =>
        error instanceof InvalidKeyError && /Unsupported JWK curve "undefined"/.test(error.message),
    );
  });
});

describe('bytesEqual', () => {
  it('is true for equal contents, including two empty arrays', () => {
    assert.equal(bytesEqual(fromHex('0102'), fromHex('0102')), true);
    assert.equal(bytesEqual(new Uint8Array(0), new Uint8Array(0)), true);
  });

  it('is false for different lengths, even when one is a prefix of the other', () => {
    assert.equal(bytesEqual(fromHex('0102'), fromHex('010203')), false);
    assert.equal(bytesEqual(fromHex('010203'), fromHex('0102')), false);
  });

  it('is false when the contents differ in a single bit', () => {
    assert.equal(bytesEqual(fromHex('0102'), fromHex('0103')), false);
  });
});
