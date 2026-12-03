/**
 * Remaining branches of the in-memory provider: the lookup and duplicate
 * errors, key agreement refused on a signing curve, mismatched curves, export,
 * and the isolation of one instance's keys from another's.
 */

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  KeyAlreadyExistsError,
  KeyNotFoundError,
  UnsupportedOperationError,
  type Curve,
} from '@open-transaction-layer/keys';
import { importPkcs8, publicKeyFrom, signWith, verifyWith } from '@open-transaction-layer/keys/node';
import { InMemoryKeyProvider } from '../src/in-memory.ts';

const MESSAGE = new TextEncoder().encode('in-memory edge cases');
const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');

describe('InMemoryKeyProvider edge cases', () => {
  it('declares the same curves and capabilities as the file provider', () => {
    const caps = new InMemoryKeyProvider().capabilities();
    assert.deepEqual([...caps.signing], ['Ed25519', 'P-256']);
    assert.deepEqual([...caps.keyAgreement], ['X25519', 'P-256']);
    assert.equal(caps.canGenerate, true);
    assert.equal(caps.canExportPrivateKey, true);
  });

  it('reports a missing key on lookup as KeyNotFoundError carrying its label', async () => {
    await assert.rejects(
      () => new InMemoryKeyProvider().getKey('absent'),
      (error: unknown) => error instanceof KeyNotFoundError && error.label === 'absent',
    );
  });

  it('refuses to overwrite a key, and keeps the original public key', async () => {
    const provider = new InMemoryKeyProvider();
    const original = await provider.generateKey('dup', 'Ed25519');
    await assert.rejects(
      () => provider.generateKey('dup', 'P-256'),
      (error: unknown) => error instanceof KeyAlreadyExistsError && error.label === 'dup',
    );
    const after = await provider.getKey('dup');
    assert.equal(after.curve, 'Ed25519');
    assert.equal(hex(after.publicKey.bytes), hex(original.publicKey.bytes));
  });

  it('stores nothing when generation fails for a curve it does not support', async () => {
    const provider = new InMemoryKeyProvider();
    await assert.rejects(() => provider.generateKey('nocurve', 'secp256k1' as unknown as Curve));
    assert.deepEqual(await provider.listKeys(), []);
  });

  it('reports the in-memory provider id in the key handle, with an ISO creation time', async () => {
    const info = await new InMemoryKeyProvider().generateKey('handled', 'X25519');
    assert.equal(info.handle.providerRef, 'in-memory:handled');
    assert.equal(new Date(info.createdAt ?? '').toISOString(), info.createdAt);
  });

  it('lists the keys it holds, and keeps two instances fully separate', async () => {
    const first = new InMemoryKeyProvider();
    const second = new InMemoryKeyProvider();
    await first.generateKey('one', 'Ed25519');
    await first.generateKey('two', 'P-256');
    assert.deepEqual((await first.listKeys()).map((k) => k.handle.label).sort(), ['one', 'two']);
    assert.deepEqual(await second.listKeys(), []);
    await assert.rejects(() => second.getKey('one'), KeyNotFoundError);
  });

  it('signs with Ed25519 and P-256 and verifies under the reported public key', async () => {
    const provider = new InMemoryKeyProvider();
    for (const curve of ['Ed25519', 'P-256'] as const) {
      const info = await provider.generateKey(`sign-${curve}`, curve);
      const signature = await provider.sign(`sign-${curve}`, MESSAGE);
      assert.equal(signature.length, 64);
      assert.ok(verifyWith(info.publicKey, MESSAGE, signature), curve);
    }
  });

  it('refuses to sign with X25519, naming the key and its curve', async () => {
    const provider = new InMemoryKeyProvider();
    await provider.generateKey('agree', 'X25519');
    await assert.rejects(
      () => provider.sign('agree', MESSAGE),
      (error: unknown) =>
        error instanceof UnsupportedOperationError &&
        error.message === 'Key "agree" uses X25519, which cannot sign',
    );
  });

  it('reports a signing request for an unknown key as KeyNotFoundError', async () => {
    await assert.rejects(() => new InMemoryKeyProvider().sign('absent', MESSAGE), KeyNotFoundError);
  });

  it('refuses key agreement with an Ed25519 key, naming the key and its curve', async () => {
    // The check fires before any Diffie-Hellman is attempted.
    const provider = new InMemoryKeyProvider();
    await provider.generateKey('signer', 'Ed25519');
    const peer = await provider.generateKey('peer', 'X25519');
    await assert.rejects(
      () => provider.deriveSharedSecret('signer', peer.publicKey),
      (error: unknown) =>
        error instanceof UnsupportedOperationError &&
        error.message === 'Key "signer" uses Ed25519, which cannot perform key agreement',
    );
  });

  it('reports key agreement on an unknown label as KeyNotFoundError', async () => {
    const provider = new InMemoryKeyProvider();
    const peer = await provider.generateKey('peer', 'X25519');
    await assert.rejects(() => provider.deriveSharedSecret('absent', peer.publicKey), KeyNotFoundError);
  });

  it('refuses key agreement with a peer on a different curve', async () => {
    const provider = new InMemoryKeyProvider();
    await provider.generateKey('local', 'X25519');
    const peer = await provider.generateKey('peer', 'P-256');
    await assert.rejects(
      () => provider.deriveSharedSecret('local', peer.publicKey),
      (error: unknown) => error instanceof UnsupportedOperationError && /matching curves/.test(error.message),
    );
  });

  it('derives the same secret from both sides for X25519 and P-256', async () => {
    const provider = new InMemoryKeyProvider();
    for (const curve of ['X25519', 'P-256'] as const) {
      const alice = await provider.generateKey(`alice-${curve}`, curve);
      const bob = await provider.generateKey(`bob-${curve}`, curve);
      const fromAlice = await provider.deriveSharedSecret(`alice-${curve}`, bob.publicKey);
      const fromBob = await provider.deriveSharedSecret(`bob-${curve}`, alice.publicKey);
      assert.equal(hex(fromAlice), hex(fromBob), curve);
    }
  });

  it('exports PKCS#8 that reimports to the stored public key, for every curve', async () => {
    const provider = new InMemoryKeyProvider();
    for (const curve of ['Ed25519', 'X25519', 'P-256'] as const) {
      const info = await provider.generateKey(`export-${curve}`, curve);
      const reimported = importPkcs8(await provider.exportPrivateKey(`export-${curve}`));
      assert.equal(hex(publicKeyFrom(reimported, curve).bytes), hex(info.publicKey.bytes), curve);
    }
  });

  it('exports a key that signs exactly as the provider does, for Ed25519', async () => {
    const provider = new InMemoryKeyProvider();
    await provider.generateKey('sigcheck', 'Ed25519');
    const reimported = importPkcs8(await provider.exportPrivateKey('sigcheck'));
    assert.equal(
      hex(signWith(reimported, 'Ed25519', MESSAGE)),
      hex(await provider.sign('sigcheck', MESSAGE)),
    );
  });

  it('reports an export for an unknown label as KeyNotFoundError', async () => {
    await assert.rejects(() => new InMemoryKeyProvider().exportPrivateKey('absent'), KeyNotFoundError);
  });
});
