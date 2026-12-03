/**
 * JWE edge cases: malformed compact serialisation, protected-header fields
 * that are the wrong type or the wrong curve, IV and tag lengths, tampering
 * with each segment, key-agreement failures, and the header shape that the
 * optional apu, apv and kid fields produce.
 *
 * Header rewrites are detected by the GCM tag, so the header checks that run
 * before any cryptography are reached by forging the header and leaving the
 * rest of the message alone.
 */

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import type { Curve, PublicKey } from '@open-transaction-layer/keys';
import { InMemoryKeyProvider } from '@open-transaction-layer/keys-dev';
import {
  EncryptionError,
  concatKdf,
  decrypt,
  decryptToString,
  encrypt,
  JWE_ALG,
  JWE_ENC,
} from '../src/index.ts';

const MESSAGE = 'settlement instruction 2026-01-02';
const b64u = (bytes: Uint8Array | string): string => Buffer.from(bytes).toString('base64url');

const parseHeader = (segment: string): Record<string, unknown> =>
  JSON.parse(Buffer.from(segment, 'base64url').toString('utf8')) as Record<string, unknown>;

/** Replace the protected header of a compact message with the result of `edit`. */
function reheader(jwe: string, edit: (header: Record<string, unknown>) => void): string {
  const segments = jwe.split('.');
  const header = parseHeader(segments[0] ?? '');
  edit(header);
  segments[0] = b64u(JSON.stringify(header));
  return segments.join('.');
}

/** Replace one segment of a compact message with `change(decoded bytes)`. */
function mutateSegment(jwe: string, index: number, change: (bytes: Buffer) => Buffer): string {
  const segments = jwe.split('.');
  segments[index] = b64u(change(Buffer.from(segments[index] ?? '', 'base64url')));
  return segments.join('.');
}

const flipFirstBit = (bytes: Buffer): Buffer => {
  const copy = Buffer.from(bytes);
  copy[0] = (copy[0] ?? 0) ^ 0x01;
  return copy;
};

async function recipientWith(curve: Curve): Promise<{ provider: InMemoryKeyProvider; publicKey: PublicKey }> {
  const provider = new InMemoryKeyProvider();
  const info = await provider.generateKey('agreement', curve);
  return { provider, publicKey: info.publicKey };
}

const decryptWith = (jwe: string, provider: InMemoryKeyProvider) =>
  decrypt({ jwe, provider, keyLabel: 'agreement' });

describe('compact serialisation', () => {
  it('rejects a message with too few or too many segments, naming the count', async () => {
    const { provider } = await recipientWith('X25519');
    const cases: [string, number][] = [
      ['a', 1],
      ['a.b.c.d', 4],
      ['a.b.c.d.e.f', 6],
    ];
    for (const [jwe, count] of cases) {
      await assert.rejects(
        () => decryptWith(jwe, provider),
        (error: unknown) =>
          error instanceof EncryptionError &&
          error.message ===
            `Not a JWE Compact Serialization: expected 5 dot-separated segments, got ${count}`,
        jwe,
      );
    }
  });

  it('rejects a protected header that is not base64url-encoded JSON', async () => {
    const { provider } = await recipientWith('X25519');
    await assert.rejects(
      () => decryptWith(`${b64u('not json')}..AAAAAAAAAAAAAAAA.AA.AAAAAAAAAAAAAAAAAAAAAA`, provider),
      (error: unknown) => error instanceof EncryptionError && /not valid JSON/.test(error.message),
    );
  });

  it('rejects an unsupported alg whatever its JSON type', async () => {
    const { provider, publicKey } = await recipientWith('X25519');
    const jwe = encrypt({ plaintext: MESSAGE, recipientPublicKey: publicKey });
    for (const value of [5, null, ['ECDH-ES']]) {
      const forged = reheader(jwe, (header) => {
        header['alg'] = value;
      });
      await assert.rejects(
        () => decryptWith(forged, provider),
        (error: unknown) => error instanceof EncryptionError && /Unsupported JWE alg/.test(error.message),
        `alg ${JSON.stringify(value)}`,
      );
    }
  });
});

describe('protected header fields', () => {
  it('rejects a header that carries no ephemeral public key', async () => {
    const { provider, publicKey } = await recipientWith('X25519');
    const jwe = encrypt({ plaintext: MESSAGE, recipientPublicKey: publicKey });
    const forged = reheader(jwe, (header) => {
      delete header['epk'];
    });
    await assert.rejects(
      () => decryptWith(forged, provider),
      (error: unknown) =>
        error instanceof EncryptionError && /carries no ephemeral public key/.test(error.message),
    );
  });

  it('rejects an epk that is not a public key of a known curve', async () => {
    const { provider, publicKey } = await recipientWith('X25519');
    const jwe = encrypt({ plaintext: MESSAGE, recipientPublicKey: publicKey });
    const malformed: unknown[] = [
      { kty: 'OKP', crv: 'secp256k1', x: b64u(new Uint8Array(32)) },
      { kty: 'OKP', crv: 'X25519', x: b64u(new Uint8Array(31)) },
      { kty: 'EC', crv: 'P-256', x: b64u(new Uint8Array(31)), y: b64u(new Uint8Array(32)) },
      { kty: 'OKP', crv: 'X25519', x: 7 },
      null,
      'not-a-jwk',
    ];
    for (const epk of malformed) {
      const forged = reheader(jwe, (header) => {
        header['epk'] = epk;
      });
      await assert.rejects(
        () => decryptWith(forged, provider),
        (error: unknown) =>
          error instanceof EncryptionError && error.message === 'JWE header epk is not a valid public key',
        JSON.stringify(epk),
      );
    }
  });

  it('wraps a key-agreement failure caused by an Ed25519 epk, keeping the cause', async () => {
    const { provider, publicKey } = await recipientWith('X25519');
    const jwe = encrypt({ plaintext: MESSAGE, recipientPublicKey: publicKey });
    const forged = reheader(jwe, (header) => {
      header['epk'] = { kty: 'OKP', crv: 'Ed25519', x: b64u(new Uint8Array(32).fill(9)) };
    });
    const error: unknown = await decryptWith(forged, provider).catch((caught: unknown) => caught);
    assert.ok(error instanceof EncryptionError);
    assert.equal(error.message, 'Key agreement with key "agreement" failed');
    assert.ok(error.cause instanceof Error, 'the underlying agreement error must be kept as the cause');
  });

  it('wraps a key-agreement failure when the epk curve differs from the recipient key', async () => {
    const { provider, publicKey } = await recipientWith('X25519');
    const jwe = encrypt({ plaintext: MESSAGE, recipientPublicKey: publicKey });
    const forged = reheader(jwe, (header) => {
      header['epk'] = {
        kty: 'EC',
        crv: 'P-256',
        x: b64u(new Uint8Array(32).fill(1)),
        y: b64u(new Uint8Array(32).fill(2)),
      };
    });
    await assert.rejects(
      () => decryptWith(forged, provider),
      (error: unknown) =>
        error instanceof EncryptionError && error.message === 'Key agreement with key "agreement" failed',
    );
  });

  it('wraps a P-256 epk that is not on the curve as a key-agreement failure', async () => {
    const { provider, publicKey } = await recipientWith('P-256');
    const jwe = encrypt({ plaintext: MESSAGE, recipientPublicKey: publicKey });
    const forged = reheader(jwe, (header) => {
      header['epk'] = {
        kty: 'EC',
        crv: 'P-256',
        x: b64u(new Uint8Array(32).fill(1)),
        y: b64u(new Uint8Array(32).fill(1)),
      };
    });
    await assert.rejects(
      () => decryptWith(forged, provider),
      (error: unknown) =>
        error instanceof EncryptionError && error.message === 'Key agreement with key "agreement" failed',
    );
  });

  it('rejects apu or apv that is present but not a string', async () => {
    const { provider, publicKey } = await recipientWith('X25519');
    const jwe = encrypt({
      plaintext: MESSAGE,
      recipientPublicKey: publicKey,
      recipientKeyId: 'kid-1',
      senderInfo: 'sender',
    });
    for (const field of ['apu', 'apv'] as const) {
      for (const value of [5, null, { nested: true }]) {
        const forged = reheader(jwe, (header) => {
          header[field] = value;
        });
        await assert.rejects(
          () => decryptWith(forged, provider),
          (error: unknown) =>
            error instanceof EncryptionError &&
            error.message === `JWE header ${field} must be a base64url string`,
          `${field}=${JSON.stringify(value)}`,
        );
      }
    }
  });
});

describe('IV and authentication tag lengths', () => {
  it('rejects an IV that is too long or empty, naming the length it found', async () => {
    const { provider, publicKey } = await recipientWith('X25519');
    const segments = encrypt({ plaintext: MESSAGE, recipientPublicKey: publicKey }).split('.');
    const cases: [Buffer, number][] = [
      [Buffer.alloc(13), 13],
      [Buffer.alloc(0), 0],
    ];
    for (const [iv, length] of cases) {
      const forged = [...segments];
      forged[2] = b64u(iv);
      await assert.rejects(
        () => decryptWith(forged.join('.'), provider),
        (error: unknown) =>
          error instanceof EncryptionError && error.message === `JWE IV must be 12 bytes, got ${length}`,
      );
    }
  });

  it('rejects an authentication tag that is too long', async () => {
    const { provider, publicKey } = await recipientWith('X25519');
    const segments = encrypt({ plaintext: MESSAGE, recipientPublicKey: publicKey }).split('.');
    segments[4] = b64u(Buffer.alloc(17));
    await assert.rejects(
      () => decryptWith(segments.join('.'), provider),
      (error: unknown) =>
        error instanceof EncryptionError &&
        error.message === 'JWE authentication tag must be 16 bytes, got 17',
    );
  });
});

describe('tampering with each segment', () => {
  it('rejects a flipped IV bit, a truncated or extended ciphertext, and a flipped tag bit', async () => {
    const { provider, publicKey } = await recipientWith('X25519');
    const jwe = encrypt({ plaintext: MESSAGE, recipientPublicKey: publicKey });

    const tamperings: [string, string][] = [
      ['iv with a bit flipped', mutateSegment(jwe, 2, flipFirstBit)],
      ['ciphertext truncated', mutateSegment(jwe, 3, (bytes) => bytes.subarray(0, bytes.length - 1))],
      ['ciphertext extended', mutateSegment(jwe, 3, (bytes) => Buffer.concat([bytes, Buffer.from([0x00])]))],
      ['tag with a bit flipped', mutateSegment(jwe, 4, flipFirstBit)],
    ];
    for (const [description, forged] of tamperings) {
      await assert.rejects(
        () => decryptWith(forged, provider),
        (error: unknown) => error instanceof EncryptionError,
        description,
      );
    }
  });

  it('rejects a message whose header was taken from a different encryption', async () => {
    // Each message has its own ephemeral key and IV. Splicing one message's
    // header onto another's ciphertext must fail on the tag, not decrypt.
    const { provider, publicKey } = await recipientWith('X25519');
    const first = encrypt({ plaintext: MESSAGE, recipientPublicKey: publicKey }).split('.');
    const second = encrypt({ plaintext: MESSAGE, recipientPublicKey: publicKey }).split('.');
    const spliced = [second[0], first[1], first[2], first[3], first[4]].join('.');
    await assert.rejects(() => decryptWith(spliced, provider), EncryptionError);
  });

  it('rejects a ciphertext presented under a different recipient key label', async () => {
    const { provider, publicKey } = await recipientWith('X25519');
    await provider.generateKey('other', 'X25519');
    const jwe = encrypt({ plaintext: MESSAGE, recipientPublicKey: publicKey });
    await assert.rejects(
      () => decrypt({ jwe, provider, keyLabel: 'other' }),
      (error: unknown) => error instanceof EncryptionError,
    );
  });
});

describe('envelope shape and round trips', () => {
  it('emits only the header fields the options ask for', async () => {
    const { publicKey } = await recipientWith('X25519');
    const headerOf = (jwe: string): string[] => Object.keys(parseHeader(jwe.split('.')[0] ?? '')).sort();

    assert.deepEqual(headerOf(encrypt({ plaintext: MESSAGE, recipientPublicKey: publicKey })), [
      'alg',
      'enc',
      'epk',
    ]);
    assert.deepEqual(
      headerOf(encrypt({ plaintext: MESSAGE, recipientPublicKey: publicKey, senderInfo: 'sender' })),
      ['alg', 'apu', 'enc', 'epk'],
    );
    assert.deepEqual(
      headerOf(encrypt({ plaintext: MESSAGE, recipientPublicKey: publicKey, recipientKeyId: 'kid-1' })),
      ['alg', 'apv', 'enc', 'epk', 'kid'],
    );
  });

  it('round-trips a message that carries both the sender and the recipient key id', async () => {
    const { provider, publicKey } = await recipientWith('P-256');
    const jwe = encrypt({
      plaintext: MESSAGE,
      recipientPublicKey: publicKey,
      senderInfo: 'did:webvh:sender',
      recipientKeyId: 'did:webvh:recipient#agreement',
    });
    const header = parseHeader(jwe.split('.')[0] ?? '');
    assert.equal(header['alg'], JWE_ALG);
    assert.equal(header['enc'], JWE_ENC);
    assert.equal(await decryptToString({ jwe, provider, keyLabel: 'agreement' }), MESSAGE);
  });

  it('round-trips an empty plaintext and a multi-byte UTF-8 plaintext', async () => {
    const { provider, publicKey } = await recipientWith('X25519');
    const empty = encrypt({ plaintext: '', recipientPublicKey: publicKey });
    assert.equal(await decryptToString({ jwe: empty, provider, keyLabel: 'agreement' }), '');

    const unicode = 'Zahlung für 2026, €1.000 🔐';
    const sealed = encrypt({ plaintext: unicode, recipientPublicKey: publicKey });
    assert.equal(await decryptToString({ jwe: sealed, provider, keyLabel: 'agreement' }), unicode);
  });

  it('returns the exact bytes from decrypt', async () => {
    const { provider, publicKey } = await recipientWith('X25519');
    const jwe = encrypt({ plaintext: Uint8Array.from([0, 255, 1]), recipientPublicKey: publicKey });
    assert.deepEqual([...(await decrypt({ jwe, provider, keyLabel: 'agreement' }))], [0, 255, 1]);
  });

  it('refuses to encrypt to a P-256 point that is not on the curve', () => {
    assert.throws(() =>
      encrypt({
        plaintext: MESSAGE,
        recipientPublicKey: {
          curve: 'P-256',
          bytes: Uint8Array.from([0x04, ...new Uint8Array(64).fill(0x01)]),
        },
      }),
    );
  });
});

describe('Concat KDF', () => {
  const Z = Uint8Array.from({ length: 32 }, (_, i) => i);
  const utf8 = (s: string) => new TextEncoder().encode(s);
  const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');

  it('binds the output length, so a shorter key is not a prefix of a longer one', () => {
    // keydatalen is part of the hashed input (RFC 7518 4.6.2), which keeps keys
    // of different sizes from ever sharing bytes.
    const full = concatKdf(Z, JWE_ENC, utf8('a'), utf8('b'));
    const short = concatKdf(Z, JWE_ENC, utf8('a'), utf8('b'), 16);
    assert.equal(short.length, 16);
    assert.notEqual(hex(short), hex(full.slice(0, 16)));
  });

  it('distinguishes the sender and recipient parties', () => {
    assert.notEqual(
      hex(concatKdf(Z, JWE_ENC, utf8('alice'), utf8('bob'))),
      hex(concatKdf(Z, JWE_ENC, utf8('bob'), utf8('alice'))),
    );
  });
});
