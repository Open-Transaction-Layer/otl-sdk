/**
 * Edge cases for the file provider: construction and permissions, label
 * validation and traversal, refusal to overwrite, corrupted and tampered key
 * files, the verification cache, and the key-agreement and export paths.
 *
 * Every directory is created under os.tmpdir() with mkdtempSync and removed
 * when the file finishes. The real home directory is never touched.
 */

import assert from 'node:assert/strict';
import { createCipheriv, pbkdf2Sync } from 'node:crypto';
import {
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
  chmodSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import {
  InvalidKeyError,
  KeyAlreadyExistsError,
  KeyNotFoundError,
  UnsupportedOperationError,
  type Curve,
} from '@open-transaction-layer/keys';
import { importPkcs8, publicKeyFrom, signWith } from '@open-transaction-layer/keys/node';
import { FileKeyProvider } from '../src/file.ts';

const PASSPHRASE = 'correct horse battery staple';
const MESSAGE = new TextEncoder().encode('file provider edge cases');
const created: string[] = [];

after(() => {
  for (const directory of created) rmSync(directory, { recursive: true, force: true });
});

function freshDir(): string {
  const directory = mkdtempSync(join(tmpdir(), 'otl-keys-file-edge-'));
  created.push(directory);
  return directory;
}

const freshProvider = (directory: string, passphrase = PASSPHRASE): FileKeyProvider =>
  new FileKeyProvider({ directory, passphrase });

const keyPath = (directory: string, label: string): string => join(directory, `${label}.json`);
const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');

/** Edit a key file's JSON in place. */
function editKeyFile(directory: string, label: string, edit: (file: Record<string, unknown>) => void): void {
  const path = keyPath(directory, label);
  const file = JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>;
  edit(file);
  writeFileSync(path, JSON.stringify(file));
}

const wrappedOf = (file: Record<string, unknown>): Record<string, unknown> =>
  file['privateKey'] as Record<string, unknown>;

/** Replace one base64 field of the encrypted private key with `change(decoded)`. */
function tamperWrappedField(
  directory: string,
  label: string,
  field: string,
  change: (bytes: Buffer) => Buffer,
): void {
  editKeyFile(directory, label, (file) => {
    const wrapped = wrappedOf(file);
    wrapped[field] = change(Buffer.from(wrapped[field] as string, 'base64')).toString('base64');
  });
}

const flipFirstBit = (bytes: Buffer): Buffer => {
  const copy = Buffer.from(bytes);
  copy[0] = (copy[0] ?? 0) ^ 0x01;
  return copy;
};

describe('FileKeyProvider construction and permissions', () => {
  it('refuses an undefined passphrase, which JavaScript callers can still pass', () => {
    assert.throws(
      () => new FileKeyProvider({ directory: freshDir(), passphrase: undefined as unknown as string }),
      InvalidKeyError,
    );
  });

  it('creates a missing directory tree, with the leaf at mode 0700', () => {
    const directory = join(freshDir(), 'nested', 'keys');
    freshProvider(directory);
    assert.equal(statSync(directory).mode & 0o777, 0o700);
  });

  it('tightens a pre-existing directory that was created more permissively', () => {
    const directory = freshDir();
    chmodSync(directory, 0o755);
    freshProvider(directory);
    assert.equal(statSync(directory).mode & 0o777, 0o700);
  });

  it('declares the curves and capabilities that the file provider implements', () => {
    const caps = freshProvider(freshDir()).capabilities();
    assert.deepEqual([...caps.signing], ['Ed25519', 'P-256']);
    assert.deepEqual([...caps.keyAgreement], ['X25519', 'P-256']);
    assert.equal(caps.canGenerate, true);
    assert.equal(caps.canExportPrivateKey, true);
  });

  it('reports the file provider id in the key handle', async () => {
    const info = await freshProvider(freshDir()).generateKey('handled', 'Ed25519');
    assert.equal(info.handle.providerRef, 'file:handled');
    assert.equal(new Date(info.createdAt ?? '').toISOString(), info.createdAt);
  });
});

describe('label validation', () => {
  it('accepts the boundary lengths of one and sixty-four characters', async () => {
    const provider = freshProvider(freshDir());
    await provider.generateKey('a', 'Ed25519');
    await provider.generateKey('b'.repeat(64), 'Ed25519');
    assert.equal((await provider.getKey('b'.repeat(64))).handle.label, 'b'.repeat(64));
  });

  it('rejects a double dot even when every other character is allowed', async () => {
    const provider = freshProvider(freshDir());
    await assert.rejects(() => provider.generateKey('a..b', 'Ed25519'), InvalidKeyError);
  });

  it('rejects whitespace, leading punctuation, separators, NUL and non-ASCII letters', async () => {
    const provider = freshProvider(freshDir());
    for (const label of ['a b', '-a', '_a', '.a', 'a/b', 'a\\b', 'a\0b', 'é', 'a:b', '']) {
      await assert.rejects(
        () => provider.generateKey(label, 'Ed25519'),
        (error: unknown) => error instanceof InvalidKeyError && /Invalid key label/.test(error.message),
        `label ${JSON.stringify(label)}`,
      );
    }
  });

  it('applies the same check to every read path, so a traversal label never reaches the filesystem', async () => {
    const directory = freshDir();
    const provider = freshProvider(directory);
    await provider.generateKey('real', 'X25519');
    const peer = await provider.generateKey('peer', 'X25519');
    for (const label of ['../real', '..', 'a/../real']) {
      await assert.rejects(() => provider.getKey(label), InvalidKeyError, `getKey ${label}`);
      await assert.rejects(() => provider.sign(label, MESSAGE), InvalidKeyError, `sign ${label}`);
      await assert.rejects(() => provider.exportPrivateKey(label), InvalidKeyError, `export ${label}`);
      await assert.rejects(
        () => provider.deriveSharedSecret(label, peer.publicKey),
        InvalidKeyError,
        `derive ${label}`,
      );
    }
  });
});

describe('generation', () => {
  it('refuses to overwrite an existing key, and leaves its bytes untouched', async () => {
    const directory = freshDir();
    const provider = freshProvider(directory);
    await provider.generateKey('keep', 'Ed25519');
    const before = readFileSync(keyPath(directory, 'keep'));

    await assert.rejects(
      () => provider.generateKey('keep', 'P-256'),
      (error: unknown) => error instanceof KeyAlreadyExistsError && error.label === 'keep',
    );
    assert.ok(
      readFileSync(keyPath(directory, 'keep')).equals(before),
      'the original key file must be unchanged',
    );
  });

  it('treats a dangling symlink at the key path as an existing key', async () => {
    // existsSync() follows the link and reports false, but the exclusive
    // create still fails. The provider must report a duplicate, not write
    // through the link to wherever it points.
    const directory = freshDir();
    const target = join(directory, 'missing-target.json');
    symlinkSync(target, keyPath(directory, 'race'));
    await assert.rejects(
      () => freshProvider(directory).generateKey('race', 'Ed25519'),
      (error: unknown) => error instanceof KeyAlreadyExistsError && error.label === 'race',
    );
    assert.equal(existsSync(target), false, 'no file may be created through the symlink');
  });

  it('passes a write failure through unchanged rather than reporting a duplicate', async () => {
    const directory = freshDir();
    const provider = freshProvider(directory);
    rmSync(directory, { recursive: true, force: true });
    await assert.rejects(
      () => provider.generateKey('gone', 'Ed25519'),
      (error: unknown) =>
        !(error instanceof KeyAlreadyExistsError) && (error as NodeJS.ErrnoException).code === 'ENOENT',
    );
  });

  it('leaves no partial file when the requested curve cannot be generated', async () => {
    const directory = freshDir();
    const provider = freshProvider(directory);
    await assert.rejects(() => provider.generateKey('nocurve', 'secp256k1' as unknown as Curve));
    assert.equal(existsSync(keyPath(directory, 'nocurve')), false);
  });

  it('never writes the passphrase into the key file', async () => {
    const directory = freshDir();
    await freshProvider(directory).generateKey('plain', 'Ed25519');
    assert.ok(!readFileSync(keyPath(directory, 'plain'), 'utf8').includes(PASSPHRASE));
  });
});

describe('reading key files', () => {
  it('reports a missing key as KeyNotFoundError carrying its label', async () => {
    await assert.rejects(
      () => freshProvider(freshDir()).getKey('absent'),
      (error: unknown) => error instanceof KeyNotFoundError && error.label === 'absent',
    );
  });

  it('rejects an empty key file, and one truncated part way through', async () => {
    const directory = freshDir();
    await freshProvider(directory).generateKey('damaged', 'Ed25519');
    const whole = readFileSync(keyPath(directory, 'damaged'), 'utf8');

    for (const content of ['', whole.slice(0, Math.floor(whole.length / 2))]) {
      writeFileSync(keyPath(directory, 'damaged'), content);
      await assert.rejects(
        () => freshProvider(directory).getKey('damaged'),
        (error: unknown) => error instanceof InvalidKeyError && /not valid JSON/.test(error.message),
        `content of length ${content.length}`,
      );
    }
  });

  it('refuses a key file with its encrypted private key section removed, as an InvalidKeyError', async () => {
    const directory = freshDir();
    await freshProvider(directory).generateKey('stripped', 'Ed25519');
    editKeyFile(directory, 'stripped', (file) => {
      delete file['privateKey'];
    });
    await assert.rejects(
      () => freshProvider(directory).getKey('stripped'),
      (error: unknown) =>
        error instanceof InvalidKeyError && /does not hold a Ed25519 key/.test(error.message),
    );
  });

  it('rejects a key file in an unsupported format version', async () => {
    const directory = freshDir();
    await freshProvider(directory).generateKey('future', 'Ed25519');
    editKeyFile(directory, 'future', (file) => {
      file['version'] = 2;
    });
    await assert.rejects(
      () => freshProvider(directory).getKey('future'),
      (error: unknown) => error instanceof InvalidKeyError && /unsupported version 2/.test(error.message),
    );
  });

  it('rejects a key file whose KDF or cipher is not the one this version writes', async () => {
    const directory = freshDir();
    await freshProvider(directory).generateKey('scheme', 'Ed25519');
    const original = readFileSync(keyPath(directory, 'scheme'));

    const swaps: [string, string][] = [
      ['kdf', 'pbkdf2-sha512'],
      ['cipher', 'aes-128-gcm'],
    ];
    for (const [field, value] of swaps) {
      writeFileSync(keyPath(directory, 'scheme'), original);
      editKeyFile(directory, 'scheme', (file) => {
        wrappedOf(file)[field] = value;
      });
      await assert.rejects(
        () => freshProvider(directory).sign('scheme', MESSAGE),
        (error: unknown) =>
          error instanceof InvalidKeyError &&
          /unsupported or out-of-range encryption scheme/.test(error.message),
        `${field}=${value}`,
      );
    }
  });

  it('rejects iteration counts outside the accepted range, before doing any key derivation', async () => {
    const directory = freshDir();
    await freshProvider(directory).generateKey('iterations', 'Ed25519');
    const original = readFileSync(keyPath(directory, 'iterations'));

    const counts: unknown[] = [99_999, 10_000_001, 600_000.5, '600000', 0, -1];
    for (const count of counts) {
      writeFileSync(keyPath(directory, 'iterations'), original);
      editKeyFile(directory, 'iterations', (file) => {
        wrappedOf(file)['iterations'] = count;
      });
      await assert.rejects(
        () => freshProvider(directory).getKey('iterations'),
        (error: unknown) =>
          error instanceof InvalidKeyError && /out-of-range encryption scheme/.test(error.message),
        `iterations ${JSON.stringify(count)}`,
      );
    }
  });

  it('accepts the minimum iteration count, which is an inclusive bound', async () => {
    // Re-wrap an existing key at exactly 100,000 iterations and check it loads.
    const directory = freshDir();
    const provider = freshProvider(directory);
    const original = await provider.generateKey('floor', 'Ed25519');
    const pkcs8 = await provider.exportPrivateKey('floor');

    const salt = Buffer.alloc(16, 0x42);
    const nonce = Buffer.alloc(12, 0x24);
    const cipher = createCipheriv('aes-256-gcm', pbkdf2Sync(PASSPHRASE, salt, 100_000, 32, 'sha256'), nonce);
    const ciphertext = Buffer.concat([cipher.update(pkcs8), cipher.final()]);
    editKeyFile(directory, 'floor', (file) => {
      file['privateKey'] = {
        kdf: 'pbkdf2-sha256',
        iterations: 100_000,
        salt: salt.toString('base64'),
        cipher: 'aes-256-gcm',
        nonce: nonce.toString('base64'),
        ciphertext: ciphertext.toString('base64'),
        tag: cipher.getAuthTag().toString('base64'),
      };
    });

    const reloaded = await freshProvider(directory).getKey('floor');
    assert.equal(hex(reloaded.publicKey.bytes), hex(original.publicKey.bytes));
  });

  it('rejects a key file that names a curve its private key does not match', async () => {
    const directory = freshDir();
    await freshProvider(directory).generateKey('curved', 'Ed25519');
    const original = readFileSync(keyPath(directory, 'curved'));

    // Same bytes, relabelled as X25519: the recorded multikey no longer matches.
    editKeyFile(directory, 'curved', (file) => {
      file['curve'] = 'X25519';
    });
    await assert.rejects(
      () => freshProvider(directory).getKey('curved'),
      (error: unknown) =>
        error instanceof InvalidKeyError && /does not match its private key/.test(error.message),
    );

    // Relabelled as P-256: the key has no y coordinate, so the check cannot even run.
    writeFileSync(keyPath(directory, 'curved'), original);
    editKeyFile(directory, 'curved', (file) => {
      file['curve'] = 'P-256';
    });
    await assert.rejects(() => freshProvider(directory).getKey('curved'), InvalidKeyError);
  });

  it('rejects a key file that names a curve outside the OTL set', async () => {
    const directory = freshDir();
    await freshProvider(directory).generateKey('exotic', 'Ed25519');
    editKeyFile(directory, 'exotic', (file) => {
      file['curve'] = 'secp256k1';
    });
    await assert.rejects(() => freshProvider(directory).getKey('exotic'), InvalidKeyError);
  });
});

describe('tampering with the encrypted private key', () => {
  it('detects each tampered field of the encrypted private key with an InvalidKeyError', async () => {
    const directory = freshDir();
    await freshProvider(directory).generateKey('victim', 'Ed25519');
    const original = readFileSync(keyPath(directory, 'victim'));

    const tamperings: [string, string, (bytes: Buffer) => Buffer][] = [
      ['salt replaced', 'salt', () => Buffer.alloc(16, 0xab)],
      ['nonce truncated to 8 bytes', 'nonce', (bytes) => bytes.subarray(0, 8)],
      ['tag truncated to 4 bytes', 'tag', (bytes) => bytes.subarray(0, 4)],
      ['tag with one bit flipped', 'tag', flipFirstBit],
      ['ciphertext missing its last byte', 'ciphertext', (bytes) => bytes.subarray(0, bytes.length - 1)],
      [
        'ciphertext with a byte appended',
        'ciphertext',
        (bytes) => Buffer.concat([bytes, Buffer.from([0x00])]),
      ],
      ['ciphertext with one bit flipped', 'ciphertext', flipFirstBit],
    ];

    for (const [description, field, change] of tamperings) {
      writeFileSync(keyPath(directory, 'victim'), original);
      tamperWrappedField(directory, 'victim', field, change);
      await assert.rejects(
        () => freshProvider(directory).sign('victim', MESSAGE),
        (error: unknown) =>
          error instanceof InvalidKeyError &&
          /wrong passphrase, or the key file has been modified/.test(error.message),
        description,
      );
    }
  });

  it('refuses the wrong passphrase on every operation that needs the private key', async () => {
    const directory = freshDir();
    const right = freshProvider(directory);
    await right.generateKey('signing', 'Ed25519');
    await right.generateKey('agreeing', 'X25519');
    const peer = await right.generateKey('peer', 'X25519');
    const wrong = freshProvider(directory, 'not the passphrase');

    await assert.rejects(() => wrong.getKey('signing'), InvalidKeyError);
    await assert.rejects(() => wrong.listKeys(), InvalidKeyError);
    await assert.rejects(() => wrong.sign('signing', MESSAGE), InvalidKeyError);
    await assert.rejects(() => wrong.exportPrivateKey('signing'), InvalidKeyError);
    await assert.rejects(() => wrong.deriveSharedSecret('agreeing', peer.publicKey), InvalidKeyError);
  });
});

describe('verification cache', () => {
  it('returns the same key on a repeat read from the same instance', async () => {
    const directory = freshDir();
    const provider = freshProvider(directory);
    const generated = await provider.generateKey('repeat', 'Ed25519');
    const first = await provider.getKey('repeat');
    const second = await provider.getKey('repeat');
    assert.equal(hex(first.publicKey.bytes), hex(generated.publicKey.bytes));
    assert.equal(hex(second.publicKey.bytes), hex(first.publicKey.bytes));
  });

  it('re-verifies after the file changes, rather than trusting the earlier check', async () => {
    // A cache keyed by label alone would keep returning the old, verified key
    // after the file was swapped underneath the provider.
    const directory = freshDir();
    const provider = freshProvider(directory);
    await provider.generateKey('cached', 'Ed25519');
    await provider.generateKey('other', 'Ed25519');
    await provider.getKey('cached');

    const otherFile = JSON.parse(readFileSync(keyPath(directory, 'other'), 'utf8')) as {
      publicKeyMultibase: string;
    };
    editKeyFile(directory, 'cached', (file) => {
      file['publicKeyMultibase'] = otherFile.publicKeyMultibase;
    });

    await assert.rejects(() => provider.getKey('cached'), /does not match its private key/);
  });
});

describe('listing', () => {
  it('reports every key file and ignores anything else in the directory', async () => {
    const directory = freshDir();
    const provider = freshProvider(directory);
    await provider.generateKey('k1', 'Ed25519');
    await provider.generateKey('k2', 'P-256');
    writeFileSync(join(directory, 'README.txt'), 'not a key');
    writeFileSync(join(directory, 'notes'), 'not a key either');

    const labels = (await provider.listKeys()).map((k) => k.handle.label).sort();
    assert.deepEqual(labels, ['k1', 'k2']);
    assert.deepEqual(readdirSync(directory).sort(), ['README.txt', 'k1.json', 'k2.json', 'notes']);
  });

  it('lists nothing when the key directory has been removed', async () => {
    const directory = freshDir();
    const provider = freshProvider(directory);
    rmSync(directory, { recursive: true, force: true });
    assert.deepEqual(await provider.listKeys(), []);
  });
});

describe('key agreement and export', () => {
  it('refuses to sign with an X25519 key', async () => {
    const provider = freshProvider(freshDir());
    await provider.generateKey('agree', 'X25519');
    await assert.rejects(
      () => provider.sign('agree', MESSAGE),
      (error: unknown) => error instanceof UnsupportedOperationError && /cannot sign/.test(error.message),
    );
  });

  it('refuses key agreement with a signing key, naming the key', async () => {
    const provider = freshProvider(freshDir());
    await provider.generateKey('signer', 'Ed25519');
    const peer = await provider.generateKey('peer', 'X25519');
    await assert.rejects(
      () => provider.deriveSharedSecret('signer', peer.publicKey),
      (error: unknown) =>
        error instanceof UnsupportedOperationError &&
        /Key "signer" uses Ed25519, which cannot perform key agreement/.test(error.message),
    );
  });

  it('refuses key agreement with a peer on a different curve', async () => {
    const provider = freshProvider(freshDir());
    await provider.generateKey('local', 'X25519');
    const peer = await provider.generateKey('peer', 'P-256');
    await assert.rejects(
      () => provider.deriveSharedSecret('local', peer.publicKey),
      (error: unknown) => error instanceof UnsupportedOperationError && /matching curves/.test(error.message),
    );
  });

  it('derives the same P-256 secret from both sides', async () => {
    const provider = freshProvider(freshDir());
    const alice = await provider.generateKey('alice', 'P-256');
    const bob = await provider.generateKey('bob', 'P-256');
    const fromAlice = await provider.deriveSharedSecret('alice', bob.publicKey);
    const fromBob = await provider.deriveSharedSecret('bob', alice.publicKey);
    assert.equal(fromAlice.length, 32);
    assert.equal(hex(fromAlice), hex(fromBob));
  });

  it('exports PKCS#8 that reimports to the same public key, for every curve', async () => {
    const provider = freshProvider(freshDir());
    for (const curve of ['Ed25519', 'X25519', 'P-256'] as const) {
      const label = `export-${curve.toLowerCase()}`;
      const info = await provider.generateKey(label, curve);
      const reimported = importPkcs8(await provider.exportPrivateKey(label));
      assert.equal(hex(publicKeyFrom(reimported, curve).bytes), hex(info.publicKey.bytes), curve);
    }
  });

  it('exports a key that signs exactly as the provider does, for Ed25519', async () => {
    // Ed25519 signatures are deterministic, so the exported key must reproduce the provider's output byte for byte.
    const provider = freshProvider(freshDir());
    await provider.generateKey('sigcheck', 'Ed25519');
    const reimported = importPkcs8(await provider.exportPrivateKey('sigcheck'));
    const signature = await provider.sign('sigcheck', MESSAGE);
    assert.equal(hex(signWith(reimported, 'Ed25519', MESSAGE)), hex(signature));
  });

  it('reports a missing key on export as KeyNotFoundError', async () => {
    await assert.rejects(
      () => freshProvider(freshDir()).exportPrivateKey('absent'),
      (error: unknown) => error instanceof KeyNotFoundError && error.label === 'absent',
    );
  });
});
