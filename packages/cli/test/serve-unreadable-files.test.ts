import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, writeFileSync } from 'node:fs';
import { createServer, connect } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { run } from '../src/index.ts';

const storeOptions = (root: string) => ({
  root,
  passphrase: 'test-keystore-passphrase',
  preRotationPassphrase: 'a-different-prerotation-passphrase',
});

/** Run the CLI in-process, collecting what it writes to stdout and stderr. */
async function otl(root: string, ...argv: string[]) {
  let stdout = '';
  let stderr = '';
  const originalOut = process.stdout.write.bind(process.stdout);
  const originalErr = process.stderr.write.bind(process.stderr);
  process.stdout.write = (chunk: string | Uint8Array) => {
    stdout += String(chunk);
    return true;
  };
  process.stderr.write = (chunk: string | Uint8Array) => {
    stderr += String(chunk);
    return true;
  };
  try {
    const code = await run(argv, storeOptions(root));
    return { code, stdout, stderr };
  } finally {
    process.stdout.write = originalOut;
    process.stderr.write = originalErr;
  }
}

/** A port that was free a moment ago, so the test can confirm nothing took it. */
async function unusedPort(): Promise<number> {
  const probe = createServer();
  await new Promise<void>((resolve) => probe.listen(0, '127.0.0.1', resolve));
  const address = probe.address();
  await new Promise<void>((resolve) =>
    probe.close(() => {
      resolve();
    }),
  );
  assert.ok(address !== null && typeof address === 'object');
  return address.port;
}

/** True when something accepts a TCP connection on the port. */
const isListening = (port: number) =>
  new Promise<boolean>((resolve) => {
    const socket = connect(port, '127.0.0.1');
    socket.once('connect', () => {
      socket.destroy();
      resolve(true);
    });
    socket.once('error', () => {
      resolve(false);
    });
  });

describe('CLI - serve with unreadable TLS files', () => {
  const setup = async () => {
    const root = mkdtempSync(join(tmpdir(), 'otl-serve-'));
    const created = await otl(root, 'did', 'create', '--domain', 'vasp.example.com', '--json');
    assert.equal(created.code, 0);
    const present = join(root, 'present.pem');
    writeFileSync(present, 'placeholder');
    return { root, present, missing: join(root, 'missing.pem'), port: await unusedPort() };
  };

  it('reports a missing --cert by option and path, without a stack trace', async () => {
    const { root, present, missing, port } = await setup();
    const result = await otl(root, 'serve', '--cert', missing, '--key', present, '--port', String(port));
    assert.equal(result.code, 1);
    assert.match(result.stderr, /--cert/);
    assert.ok(result.stderr.includes(missing));
    assert.match(result.stderr, /not found/);
    assert.doesNotMatch(result.stderr, /\n\s+at /);
    assert.equal(await isListening(port), false);
  });

  it('reports a missing --key by option and path, without a stack trace', async () => {
    const { root, present, missing, port } = await setup();
    const result = await otl(root, 'serve', '--cert', present, '--key', missing, '--port', String(port));
    assert.equal(result.code, 1);
    assert.match(result.stderr, /--key/);
    assert.ok(result.stderr.includes(missing));
    assert.match(result.stderr, /not found/);
    assert.doesNotMatch(result.stderr, /\n\s+at /);
    assert.equal(await isListening(port), false);
  });

  it(
    'reports an unreadable --key as permission denied',
    { skip: process.platform === 'win32' || process.getuid?.() === 0 },
    async () => {
      const { root, present, port } = await setup();
      const locked = join(root, 'locked.pem');
      writeFileSync(locked, 'placeholder');
      chmodSync(locked, 0o000);
      const result = await otl(root, 'serve', '--cert', present, '--key', locked, '--port', String(port));
      assert.equal(result.code, 1);
      assert.match(result.stderr, /--key/);
      assert.ok(result.stderr.includes(locked));
      assert.match(result.stderr, /permission denied/);
      assert.doesNotMatch(result.stderr, /placeholder/);
      assert.doesNotMatch(result.stderr, /\n\s+at /);
      assert.equal(await isListening(port), false);
    },
  );
});
