import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, it } from 'node:test';
import { run } from '../src/index.ts';

interface RunResult {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

const PASSPHRASES = {
  passphrase: 'test-keystore-passphrase',
  preRotationPassphrase: 'a-different-prerotation-passphrase',
};

/** Run the CLI in-process, capturing what it writes to stdout and stderr. */
async function otl(root: string, ...argv: string[]): Promise<RunResult> {
  let stdout = '';
  let stderr = '';
  const out = process.stdout.write.bind(process.stdout);
  const err = process.stderr.write.bind(process.stderr);
  process.stdout.write = (chunk: string | Uint8Array) => {
    stdout += String(chunk);
    return true;
  };
  process.stderr.write = (chunk: string | Uint8Array) => {
    stderr += String(chunk);
    return true;
  };
  try {
    const code = await run(argv, { root, ...PASSPHRASES });
    return { code, stdout, stderr };
  } finally {
    process.stdout.write = out;
    process.stderr.write = err;
  }
}

const realFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = realFetch;
});

/**
 * Serve an export tree in place of the network and record each URL requested.
 * The commands under test are given `--allow-private-addresses`, which makes
 * the resolver use the global `fetch` that this replaces.
 */
function serve(wellKnown: string): string[] {
  const requested: string[] = [];
  globalThis.fetch = ((input: string | URL) => {
    const url = new URL(String(input));
    requested.push(url.href);
    const path = join(wellKnown, url.pathname.replace(/^\/\.well-known\//, ''));
    return Promise.resolve(
      existsSync(path) ? new Response(readFileSync(path)) : new Response(null, { status: 404 }),
    );
  }) as typeof globalThis.fetch;
  return requested;
}

async function createParticipant(): Promise<{ root: string; did: string; wellKnown: string }> {
  const root = mkdtempSync(join(tmpdir(), 'otl-cli-positional-'));
  const created = await otl(root, 'did', 'create', '--domain', 'vasp.example.com', '--json');
  assert.equal(created.code, 0, created.stderr);
  const { did, exportDir } = JSON.parse(created.stdout) as { did: string; exportDir: string };
  return { root, did, wellKnown: join(exportDir, '.well-known') };
}

describe('CLI - a DID given after a boolean flag', () => {
  it('validate finds it', async () => {
    const { root, did, wellKnown } = await createParticipant();
    const requested = serve(wellKnown);

    const result = await otl(root, 'validate', '--json', did, '--allow-private-addresses');

    assert.doesNotMatch(result.stderr, /Missing required option/);
    assert.equal(result.code, 0, result.stderr);
    assert.equal((JSON.parse(result.stdout) as { did: string; valid: boolean }).valid, true);
    assert.ok(requested.some((url) => url.includes('did.jsonl')));
  });

  it('resolve finds it', async () => {
    const { root, did, wellKnown } = await createParticipant();
    const requested = serve(wellKnown);

    const result = await otl(root, 'resolve', '--json', did, '--allow-private-addresses');

    assert.doesNotMatch(result.stderr, /Missing required option/);
    assert.equal(result.code, 0, result.stderr);
    assert.equal((JSON.parse(result.stdout) as { id: string }).id, did);
    assert.ok(requested.length > 0);
  });

  it('credential fetch finds it', async () => {
    const { root, did, wellKnown } = await createParticipant();
    const published = await otl(root, 'whois', 'publish', '--allow-empty', '--json');
    assert.equal(published.code, 0, published.stderr);
    const requested = serve(wellKnown);

    const result = await otl(root, 'credential', 'fetch', '--json', did, '--allow-private-addresses');

    assert.doesNotMatch(result.stderr, /Missing required option/);
    assert.equal((JSON.parse(result.stdout) as { presentationVerified: boolean }).presentationVerified, true);
    assert.ok(requested.some((url) => url.includes('whois.vp')));
  });

  it('still takes the DID from the command position and from --did', async () => {
    const { root, did, wellKnown } = await createParticipant();
    serve(wellKnown);

    for (const argv of [
      ['validate', did, '--json', '--allow-private-addresses'],
      ['validate', '--json', '--did', did, '--allow-private-addresses'],
    ]) {
      const result = await otl(root, ...argv);
      assert.equal(result.code, 0, result.stderr);
    }
  });

  it('still reports a missing DID', async () => {
    const result = await otl(mkdtempSync(join(tmpdir(), 'otl-cli-positional-')), 'validate', '--json');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /Missing required option --did/);
  });
});
