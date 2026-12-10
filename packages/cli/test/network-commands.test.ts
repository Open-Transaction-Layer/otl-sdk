import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import type { IncomingHttpHeaders } from 'node:http';
import https from 'node:https';
import { syncBuiltinESMExports } from 'node:module';
import { createServer as createNetServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, it, mock } from 'node:test';
import { run } from '../src/index.ts';
import type { StoreOptions } from '../src/store.ts';

/*
 * Commands that talk to other participants or publish: resolve, validate,
 * credential fetch, the trust perimeter, sign/verify/encrypt/decrypt, whois
 * publish, credential add/held, export and serve.
 *
 * The CLI is called in-process through `run()`. Every remote fetch goes through
 * a fake `globalThis.fetch` that serves the export trees of the parties in the
 * test, so nothing touches a real network. Each remote command is given
 * `--allow-private-addresses`, which makes the resolver use `globalThis.fetch`;
 * without it the resolver would dial real DNS.
 */

const KEYSTORE_PASSPHRASE = 'test-keystore-passphrase';
const PREROTATION_PASSPHRASE = 'a-different-prerotation-passphrase';
/** A synthetic LEI with valid ISO 17442 check digits, matched by the example record. */
const LEI = '00000000000000000098';
const GLEIF_FILE = join(import.meta.dirname, '..', '..', '..', 'examples', 'gleif-record.json');
/** A well-formed SCID for DIDs that are never resolved. */
const SCID = 'QmScid1111111111111111111111111111111111111111';

const HAS_OPENSSL = (() => {
  try {
    execFileSync('openssl', ['version'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
})();

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

interface Captured {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

interface Party {
  /** The store root this party's CLI state lives under. */
  readonly root: string;
  readonly domain: string;
  readonly did: string;
  readonly exportDir: string;
}

interface Reply {
  readonly status: number;
  readonly headers: IncomingHttpHeaders;
  readonly body: string;
}

interface Served {
  readonly port: number;
  readonly ca: Buffer;
}

const originalFetch = globalThis.fetch;
const temporary: string[] = [];
const servers: https.Server[] = [];
let web: FakeWeb;

beforeEach(() => {
  web = new FakeWeb();
  globalThis.fetch = web.fetch;
});

afterEach(async () => {
  globalThis.fetch = originalFetch;
  await Promise.all(servers.splice(0).map(closeServer));
  for (const dir of temporary.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), 'otl-net-'));
  temporary.push(dir);
  return dir;
}

const storeOptions = (root: string): StoreOptions => ({
  root,
  passphrase: KEYSTORE_PASSPHRASE,
  preRotationPassphrase: PREROTATION_PASSPHRASE,
});

/** Run the CLI in-process and capture what it writes to stdout and stderr. */
async function otl(root: string, ...argv: string[]): Promise<Captured> {
  const stdout: string[] = [];
  const stderr: string[] = [];
  const writeStdout = process.stdout.write.bind(process.stdout);
  const writeStderr = process.stderr.write.bind(process.stderr);
  process.stdout.write = sink(stdout);
  process.stderr.write = sink(stderr);
  try {
    const code = await run(argv, storeOptions(root));
    return { code, stdout: stdout.join(''), stderr: stderr.join('') };
  } finally {
    process.stdout.write = writeStdout;
    process.stderr.write = writeStderr;
  }
}

function sink(lines: string[]): (chunk: string | Uint8Array) => boolean {
  return (chunk) => {
    lines.push(typeof chunk === 'string' ? chunk : new TextDecoder().decode(chunk));
    return true;
  };
}

/** A command that may contact a counterparty, served by the fake web. */
const net = (root: string, ...argv: string[]): Promise<Captured> =>
  otl(root, ...argv, '--allow-private-addresses');

const parseJson = (result: Captured): unknown => JSON.parse(result.stdout) as unknown;

/** Run with `--json`, require success, and return the parsed output. */
async function jsonOf(root: string, ...argv: string[]): Promise<unknown> {
  const result = await otl(root, ...argv, '--json');
  assert.equal(result.code, 0, result.stderr);
  return parseJson(result);
}

/**
 * A stand-in for `fetch` that serves `https://<domain>/.well-known/...` from the
 * export trees of the parties in a test. Anything not served is a 404, and every
 * URL requested is recorded so a test can assert what was never contacted.
 */
class FakeWeb {
  readonly requests: string[] = [];
  readonly #hosts = new Map<string, string>();
  readonly #bodies = new Map<string, string>();
  readonly #silent = new Set<string>();

  /** Serve `<wellKnown>/<file>` for `https://<domain>/.well-known/<file>`. */
  host(domain: string, wellKnown: string): void {
    this.#hosts.set(domain, wellKnown);
  }

  /** Serve `body` at one exact URL, for tampered or malformed content. */
  replace(url: string, body: string): void {
    this.#bodies.set(url, body);
  }

  /** Never answer requests to this host, so only the caller's timeout ends them. */
  silence(domain: string): void {
    this.#silent.add(domain);
  }

  readonly fetch = (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const url = new URL(input instanceof URL ? input.href : input instanceof Request ? input.url : input);
    this.requests.push(url.href);

    if (this.#silent.has(url.hostname)) {
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          const error = new Error('This operation was aborted');
          error.name = 'AbortError';
          reject(error);
        });
      });
    }

    const replaced = this.#bodies.get(url.href);
    if (replaced !== undefined) return Promise.resolve(new Response(replaced));

    const wellKnown = this.#hosts.get(url.hostname);
    const prefix = '/.well-known/';
    if (wellKnown === undefined || !url.pathname.startsWith(prefix)) {
      return Promise.resolve(new Response('Not found', { status: 404 }));
    }
    const file = join(wellKnown, url.pathname.slice(prefix.length));
    // Read directly and treat any failure as absent, rather than checking first
    // and reading after, so the file cannot change between the two steps. Reading
    // a directory fails too, which is the 404 a missing file gets.
    try {
      return Promise.resolve(new Response(readFileSync(file)));
    } catch {
      return Promise.resolve(new Response('Not found', { status: 404 }));
    }
  };
}

/** Create a DID in a fresh store and serve its export tree under `domain`. */
async function createParty(domain: string): Promise<Party> {
  const root = scratch();
  const created = (await jsonOf(root, 'did', 'create', '--domain', domain)) as {
    did: string;
    exportDir: string;
  };
  web.host(domain, join(created.exportDir, '.well-known'));
  return { root, domain, did: created.did, exportDir: created.exportDir };
}

const wellKnownUrl = (party: Party, file: string): string => `https://${party.domain}/.well-known/${file}`;

const wellKnownDir = (party: Party): string => join(party.exportDir, '.well-known');

const whoisService = (party: Party): string =>
  JSON.stringify({
    id: '#whois',
    type: 'OtlWhois',
    serviceEndpoint: wellKnownUrl(party, 'whois.vp'),
  });

/** The party's own log with the genesis timestamp changed, so its proof no longer matches. */
function tamperedLog(party: Party): string {
  const lines = readFileSync(join(wellKnownDir(party), 'did.jsonl'), 'utf8')
    .trimEnd()
    .split('\n');
  const [genesis, ...rest] = lines;
  assert.ok(genesis !== undefined, 'the party has a log');
  const entry = JSON.parse(genesis) as Record<string, unknown>;
  entry['versionTime'] = '2000-01-01T00:00:00Z';
  return `${[JSON.stringify(entry), ...rest].join('\n')}\n`;
}

/** The presentation a party has published, as a mutable object for tampering. */
const presentationOf = (party: Party): Record<string, unknown> =>
  JSON.parse(readFileSync(join(wellKnownDir(party), 'whois.vp'), 'utf8')) as Record<string, unknown>;

/**
 * The LOU issues an LEI credential to the VASP, which stores it and publishes
 * its presentation (spec 4.4). Returns the credential as issued.
 */
async function issueAndPublish(lou: Party, vasp: Party): Promise<{ id: string } & Record<string, unknown>> {
  await jsonOf(lou.root, 'credential', 'add-issuance-key');
  const issued = (await jsonOf(
    lou.root,
    'credential',
    'issue',
    '--lei',
    LEI,
    '--subject',
    vasp.did,
    '--gleif-file',
    GLEIF_FILE,
  )) as { credential: { id: string } & Record<string, unknown> };

  const file = join(scratch(), 'credential.json');
  writeFileSync(file, JSON.stringify(issued.credential));
  await jsonOf(vasp.root, 'credential', 'add', '--file', file);
  await jsonOf(vasp.root, 'whois', 'publish');
  return issued.credential;
}

// ---------------------------------------------------------------------------
// TLS serving helpers (serve)
// ---------------------------------------------------------------------------

function closeServer(server: https.Server): Promise<void> {
  return new Promise<void>((resolve) => {
    server.closeAllConnections();
    server.close(() => {
      resolve();
    });
  });
}

/** A port nothing is listening on at the moment of the call. */
function freePort(): Promise<number> {
  return new Promise<number>((resolve, reject) => {
    const probe = createNetServer();
    probe.once('error', reject);
    probe.listen(0, () => {
      const address = probe.address();
      probe.close(() => {
        if (address !== null && typeof address !== 'string') resolve(address.port);
        else reject(new Error('no free port'));
      });
    });
  });
}

/** Generate a throwaway self-signed certificate, the same way the walkthrough does. */
function makeCertificate(): { certPath: string; keyPath: string; ca: Buffer } {
  const dir = scratch();
  const certPath = join(dir, 'otl-dev.crt');
  const keyPath = join(dir, 'otl-dev.key');
  // Use a named output file: LibreSSL treats `-out -` as a literal filename.
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-days',
      '1',
      '-subj',
      '/CN=localhost',
      '-addext',
      'subjectAltName=DNS:localhost',
      '-keyout',
      keyPath,
      '-out',
      certPath,
    ],
    { stdio: 'ignore' },
  );
  return { certPath, keyPath, ca: readFileSync(certPath) };
}

/**
 * Start `serve` on a free port and return it with the certificate that trusts it.
 *
 * `cmdServe` listens and returns, so the server it creates is captured by
 * wrapping `https.createServer` and is closed again by the afterEach hook.
 */
async function startServe(root: string): Promise<Served> {
  const { certPath, keyPath, ca } = makeCertificate();
  const port = await freePort();

  const created: https.Server[] = [];
  const realCreateServer = https.createServer.bind(https);
  mock.method(https, 'createServer', (...args: Parameters<typeof https.createServer>) => {
    const server = realCreateServer(...args);
    created.push(server);
    return server;
  });
  syncBuiltinESMExports();

  let result: Captured;
  try {
    result = await otl(root, 'serve', '--port', String(port), '--cert', certPath, '--key', keyPath);
  } finally {
    mock.restoreAll();
    syncBuiltinESMExports();
  }

  assert.equal(result.code, 0, result.stderr);
  const [server] = created;
  assert.ok(server !== undefined, 'serve did not create an HTTPS server');
  servers.push(server);
  return { port, ca };
}

/**
 * GET with a raw request target. `agent: false` keeps every request on its own
 * socket, so nothing lingers to hold the test process open.
 */
function get(served: Served, path: string): Promise<Reply> {
  return new Promise<Reply>((resolve, reject) => {
    const request = https.request(
      { host: 'localhost', port: served.port, path, method: 'GET', ca: served.ca, agent: false },
      (response) => {
        const chunks: Buffer[] = [];
        response.on('data', (chunk: Buffer) => {
          chunks.push(chunk);
        });
        response.on('end', () => {
          resolve({
            status: response.statusCode ?? 0,
            headers: response.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
        response.on('error', reject);
      },
    );
    request.on('error', reject);
    request.end();
  });
}

const TLS_OPTIONS = { skip: !HAS_OPENSSL };

// ---------------------------------------------------------------------------
// resolve
// ---------------------------------------------------------------------------

describe('CLI - resolve', () => {
  it('fetches the document for a positional DID and warns that nothing was validated', async () => {
    const vasp = await createParty('vasp.example.com');
    const result = await net(scratch(), 'resolve', vasp.did);
    assert.equal(result.code, 0, result.stderr);
    assert.equal((parseJson(result) as { id: string }).id, vasp.did);
    assert.match(result.stderr, /performs no validation/);
  });

  it('reads the DID from --did as well', async () => {
    const vasp = await createParty('vasp.example.com');
    const result = await net(scratch(), 'resolve', '--did', vasp.did);
    assert.equal(result.code, 0, result.stderr);
    assert.equal((parseJson(result) as { id: string }).id, vasp.did);
  });

  it('refuses a document that declares a different DID', async () => {
    const vasp = await createParty('vasp.example.com');
    web.replace(wellKnownUrl(vasp, 'did.json'), JSON.stringify({ id: `${vasp.did}-impostor` }));
    const result = await net(scratch(), 'resolve', vasp.did);
    assert.equal(result.code, 1);
    assert.match(result.stderr, /declares id/);
  });

  it('reports a counterparty that answers with an HTTP error', async () => {
    const result = await net(scratch(), 'resolve', `did:webvh:${SCID}:nowhere.example.net`);
    assert.equal(result.code, 1);
    assert.match(result.stderr, /HTTP 404/);
  });

  it('refuses a loopback host before making any request, without --allow-private-addresses', async () => {
    const result = await otl(scratch(), 'resolve', `did:webvh:${SCID}:localhost`);
    assert.equal(result.code, 1);
    assert.match(result.stderr, /loopback, link-local or private/);
    assert.deepEqual(web.requests, [], 'the address guard must refuse before any request');
  });
});

// ---------------------------------------------------------------------------
// --timeout
// ---------------------------------------------------------------------------

describe('CLI - --timeout on remote commands', () => {
  it('rejects a value that is not a positive whole number of milliseconds', async () => {
    const vasp = await createParty('vasp.example.com');
    for (const bad of ['abc', '0', '-5', '1.5']) {
      const result = await net(scratch(), 'validate', vasp.did, '--timeout', bad);
      assert.equal(result.code, 1, bad);
      assert.match(result.stderr, /Invalid --timeout/, bad);
    }
    assert.deepEqual(web.requests, [], 'an invalid timeout must be refused before any request');
  });

  it('accepts a whole number of milliseconds', async () => {
    const vasp = await createParty('vasp.example.com');
    const result = await net(scratch(), 'validate', vasp.did, '--timeout', '5000');
    assert.equal(result.code, 0, result.stderr);
  });

  it('abandons a fetch that outlives the timeout', async () => {
    const vasp = await createParty('vasp.example.com');
    web.silence(vasp.domain);
    const result = await net(scratch(), 'validate', vasp.did, '--timeout', '50');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /Timed out after 50ms/);
    assert.ok(web.requests.includes(wellKnownUrl(vasp, 'did.jsonl')), 'the fetch was attempted');
  });

  it(
    'refuses a --timeout given without a value, rather than silently using the default',
    { todo: 'a bare --timeout is parsed as a boolean and ignored, so the default timeout applies' },
    async () => {
      const vasp = await createParty('vasp.example.com');
      const result = await net(scratch(), 'validate', vasp.did, '--timeout');
      assert.equal(result.code, 1);
      assert.match(result.stderr, /Invalid --timeout/);
    },
  );
});

// ---------------------------------------------------------------------------
// validate
// ---------------------------------------------------------------------------

describe('CLI - validate', () => {
  it('reports a valid log and how many versions it spans', async () => {
    const vasp = await createParty('vasp.example.com');
    await jsonOf(vasp.root, 'did', 'add-service', '--service', whoisService(vasp));

    const human = await net(scratch(), 'validate', vasp.did);
    assert.equal(human.code, 0, human.stderr);
    assert.match(human.stdout, /is valid across 2 version\(s\)/);
    assert.doesNotMatch(human.stdout, /deactivated/);

    const machine = await net(scratch(), 'validate', vasp.did, '--json');
    assert.equal(machine.code, 0, machine.stderr);
    assert.deepEqual(parseJson(machine), {
      did: vasp.did,
      valid: true,
      versionCount: 2,
      deactivated: false,
      issues: [],
    });
  });

  it('notes a deactivated DID without failing the validation', async () => {
    const vasp = await createParty('vasp.example.com');
    await jsonOf(vasp.root, 'did', 'deactivate', '--yes');

    const human = await net(scratch(), 'validate', vasp.did);
    assert.equal(human.code, 0, human.stderr);
    assert.match(human.stdout, /NOTE: this DID has been deactivated/);

    const machine = await net(scratch(), 'validate', vasp.did, '--json');
    assert.equal(machine.code, 0, machine.stderr);
    assert.equal((parseJson(machine) as { deactivated: boolean }).deactivated, true);
  });

  it('exits 2 and lists the issues when the log does not validate', async () => {
    const vasp = await createParty('vasp.example.com');
    web.replace(wellKnownUrl(vasp, 'did.jsonl'), tamperedLog(vasp));

    const human = await net(scratch(), 'validate', vasp.did);
    assert.equal(human.code, 2);
    assert.match(human.stdout, /FAILED validation:/);
    assert.match(human.stdout, /^ {2}- .+/m, 'each issue is listed on its own line');
    assert.match(human.stderr, /DID log failed validation/);

    const machine = await net(scratch(), 'validate', vasp.did, '--json');
    assert.equal(machine.code, 2);
    const parsed = parseJson(machine) as { valid: boolean; issues: unknown[] };
    assert.equal(parsed.valid, false);
    assert.ok(parsed.issues.length > 0, 'the JSON carries the issues');
  });

  it('lists an issue that is not tied to an entry as a plain line', async () => {
    const vasp = await createParty('vasp.example.com');
    web.replace(wellKnownUrl(vasp, 'did.jsonl'), '');

    const human = await net(scratch(), 'validate', vasp.did);
    assert.equal(human.code, 2);
    assert.match(human.stdout, /^ {2}- DID log is empty$/m);
    assert.doesNotMatch(human.stdout, /\[entry/);

    // With no genesis there is no version count or deactivation state, so
    // those members are absent from the JSON rather than reported as zero.
    const machine = await net(scratch(), 'validate', vasp.did, '--json');
    assert.equal(machine.code, 2);
    assert.deepEqual(parseJson(machine), {
      valid: false,
      issues: [{ message: 'DID log is empty' }],
    });
  });

  it(
    'accepts the DID after a boolean flag, as the argument parser allows',
    {
      todo: 'validate reads only the word after the command, so a DID placed after --json is reported as a missing --did',
    },
    async () => {
      const vasp = await createParty('vasp.example.com');
      const result = await otl(scratch(), 'validate', '--json', vasp.did, '--allow-private-addresses');
      assert.equal(result.code, 0, result.stderr);
      assert.equal((parseJson(result) as { valid: boolean }).valid, true);
    },
  );

  it('requires a DID from the positional argument or --did', async () => {
    const result = await otl(scratch(), 'validate');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /Missing required option --did/);
  });
});

// ---------------------------------------------------------------------------
// trust perimeter
// ---------------------------------------------------------------------------

const LOU_DID = `did:webvh:${SCID}:lou.example.org`;

describe('CLI - trust perimeter', () => {
  it('lists an issuer with its types sorted and its note', async () => {
    const root = scratch();
    await otl(
      root,
      'trust',
      'add',
      '--did',
      LOU_DID,
      '--type',
      'OtlLeiCredential, OtlHostingCredential',
      '--note',
      'walkthrough LOU',
    );
    const listed = await otl(root, 'trust', 'list');
    assert.equal(listed.code, 0, listed.stderr);
    assert.ok(listed.stdout.split('\n').includes(LOU_DID), `expected a line naming ${LOU_DID}`);
    assert.match(listed.stdout, /^ {2}types: OtlHostingCredential, OtlLeiCredential$/m);
    assert.match(listed.stdout, /^ {2}note: {2}walkthrough LOU$/m);
  });

  it('defaults the type to OtlLeiCredential', async () => {
    const root = scratch();
    await otl(root, 'trust', 'add', '--did', LOU_DID);
    const listed = await otl(root, 'trust', 'list');
    assert.match(listed.stdout, /^ {2}types: OtlLeiCredential$/m);
  });

  it('extends the types an issuer may issue, and keeps the note a later add does not replace', async () => {
    const root = scratch();
    await otl(root, 'trust', 'add', '--did', LOU_DID, '--note', 'first note');
    await otl(root, 'trust', 'add', '--did', LOU_DID, '--type', 'OtlHostingCredential');
    const machine = await otl(root, 'trust', 'list', '--json');
    assert.deepEqual(parseJson(machine), {
      issuers: [
        {
          did: LOU_DID,
          credentialTypes: ['OtlHostingCredential', 'OtlLeiCredential'],
          note: 'first note',
        },
      ],
      allowedCounterparties: [],
      deniedCounterparties: [],
    });
  });

  it('removes one credential type and keeps the issuer for its others, without the compromise warning', async () => {
    const root = scratch();
    await otl(root, 'trust', 'add', '--did', LOU_DID, '--type', 'OtlLeiCredential,OtlHostingCredential');
    const removed = await otl(root, 'trust', 'remove', '--did', LOU_DID, '--type', 'OtlLeiCredential');
    assert.equal(removed.code, 0, removed.stderr);
    assert.doesNotMatch(removed.stderr, /compromised trust anchor/);

    const listed = await otl(root, 'trust', 'list');
    assert.match(listed.stdout, /^ {2}types: OtlHostingCredential$/m);
    assert.doesNotMatch(listed.stdout, /OtlLeiCredential/);
  });

  it('drops the issuer and its note once its last type is removed', async () => {
    const root = scratch();
    await otl(root, 'trust', 'add', '--did', LOU_DID, '--note', 'soon gone');
    await otl(root, 'trust', 'remove', '--did', LOU_DID, '--type', 'OtlLeiCredential');
    const listed = await otl(root, 'trust', 'list');
    assert.match(listed.stdout, /Trust perimeter is empty/);
    assert.doesNotMatch(listed.stdout, /soon gone/);
  });

  it('warns that removing an issuer entirely is the response to a compromised trust anchor', async () => {
    const root = scratch();
    await otl(root, 'trust', 'add', '--did', LOU_DID);
    const removed = await otl(root, 'trust', 'remove', '--did', LOU_DID);
    assert.equal(removed.code, 0, removed.stderr);
    assert.match(removed.stderr, /compromised trust anchor/);
    assert.match(removed.stdout, /Removed/);
    assert.deepEqual(parseJson(await otl(root, 'trust', 'list', '--json')), {
      issuers: [],
      allowedCounterparties: [],
      deniedCounterparties: [],
    });
  });

  it('reports the perimeter as JSON from add, remove and list', async () => {
    const root = scratch();
    const added = await otl(root, 'trust', 'add', '--did', LOU_DID, '--note', 'n', '--json');
    assert.deepEqual(parseJson(added), {
      issuers: [{ did: LOU_DID, credentialTypes: ['OtlLeiCredential'], note: 'n' }],
      allowedCounterparties: [],
      deniedCounterparties: [],
    });

    const listed = await otl(root, 'trust', 'list', '--json');
    assert.deepEqual(parseJson(listed), parseJson(added));

    const removed = await otl(root, 'trust', 'remove', '--did', LOU_DID, '--json');
    assert.deepEqual(parseJson(removed), {
      issuers: [],
      allowedCounterparties: [],
      deniedCounterparties: [],
    });
  });

  it('says so when nothing is trusted', async () => {
    const listed = await otl(scratch(), 'trust', 'list');
    assert.equal(listed.code, 0, listed.stderr);
    assert.match(listed.stdout, /Trust perimeter is empty\. Nothing is trusted by default/);
  });

  it(
    'refuses a bare --type on trust remove, rather than removing the whole issuer',
    {
      todo: 'a bare --type is parsed as a boolean, so optionalOption returns undefined and the issuer is removed',
    },
    async () => {
      const root = scratch();
      await otl(root, 'trust', 'add', '--did', LOU_DID);
      const removed = await otl(root, 'trust', 'remove', '--did', LOU_DID, '--type');
      assert.equal(removed.code, 1);
      assert.ok(
        JSON.stringify(parseJson(await otl(root, 'trust', 'list', '--json'))).includes(LOU_DID),
        'the issuer should still be trusted',
      );
    },
  );
});

// ---------------------------------------------------------------------------
// credential fetch
// ---------------------------------------------------------------------------

describe('CLI - credential fetch', () => {
  it('rejects every credential, and never contacts the issuer, while the trust perimeter is empty', async () => {
    const lou = await createParty('lou.example.org');
    const vasp = await createParty('vasp.example.com');
    await issueAndPublish(lou, vasp);

    const result = await net(scratch(), 'credential', 'fetch', vasp.did);
    assert.equal(result.code, 2);
    assert.match(result.stderr, /trust perimeter is empty/);
    assert.match(result.stdout, /presentation: verified/);
    assert.match(result.stdout, /OtlLeiCredential: INVALID/);
    assert.match(result.stdout, /not in the local trust perimeter/);
    assert.deepEqual(
      web.requests.filter((url) => url.includes(lou.domain)),
      [],
      'the issuer must not be contacted before it is trusted (spec 5.3)',
    );
  });

  it('verifies a credential from an issuer the peer has chosen to trust', async () => {
    const lou = await createParty('lou.example.org');
    const vasp = await createParty('vasp.example.com');
    await issueAndPublish(lou, vasp);
    const peer = scratch();
    await otl(peer, 'trust', 'add', '--did', lou.did, '--note', 'walkthrough LOU');

    const result = await net(peer, 'credential', 'fetch', vasp.did);
    assert.equal(result.code, 0, result.stderr);
    assert.doesNotMatch(result.stderr, /trust perimeter is empty/);
    assert.match(result.stdout, /presentation: verified/);
    assert.match(result.stdout, /OtlLeiCredential: valid/);
  });

  it('rejects a credential once its issuer has revoked it', async () => {
    const lou = await createParty('lou.example.org');
    const vasp = await createParty('vasp.example.com');
    const credential = await issueAndPublish(lou, vasp);
    const peer = scratch();
    await otl(peer, 'trust', 'add', '--did', lou.did);

    await jsonOf(lou.root, 'credential', 'revoke', '--credential', credential.id);
    const result = await net(peer, 'credential', 'fetch', vasp.did);
    assert.equal(result.code, 2);
    assert.match(result.stdout, /OtlLeiCredential: INVALID/);
    assert.match(result.stdout, /Credential is revoked \(status list index \d+\)/);
  });

  it('fails a credential whose status list cannot be fetched (spec 5.3)', async () => {
    const lou = await createParty('lou.example.org');
    const vasp = await createParty('vasp.example.com');
    await issueAndPublish(lou, vasp);
    const peer = scratch();
    await otl(peer, 'trust', 'add', '--did', lou.did);
    rmSync(join(wellKnownDir(lou), 'status-lists', '1'));

    const result = await net(peer, 'credential', 'fetch', vasp.did);
    assert.equal(result.code, 2);
    assert.match(result.stdout, /OtlLeiCredential: INVALID/);
    assert.match(result.stdout, /Could not fetch status list/);
  });

  it('fails every credential when the presentation signature does not verify', async () => {
    const lou = await createParty('lou.example.org');
    const vasp = await createParty('vasp.example.com');
    await issueAndPublish(lou, vasp);
    const peer = scratch();
    await otl(peer, 'trust', 'add', '--did', lou.did);

    // The credential's own proof is untouched and valid, so any failure comes
    // from the holder's presentation proof (spec 5.3, binding check 2).
    const presentation = presentationOf(vasp);
    presentation['type'] = ['VerifiablePresentation', 'Tampered'];
    web.replace(wellKnownUrl(vasp, 'whois.vp'), JSON.stringify(presentation));

    const result = await net(peer, 'credential', 'fetch', vasp.did);
    assert.equal(result.code, 2);
    assert.match(result.stdout, /presentation: NOT verified/);
    assert.match(result.stdout, /Presentation proof did not verify/);
    assert.match(result.stdout, /OtlLeiCredential: INVALID/);
    assert.doesNotMatch(result.stdout, /OtlLeiCredential: valid/);
  });

  it('refuses a presentation that carries no proof', async () => {
    const lou = await createParty('lou.example.org');
    const vasp = await createParty('vasp.example.com');
    await issueAndPublish(lou, vasp);
    const presentation = presentationOf(vasp);
    delete presentation['proof'];
    web.replace(wellKnownUrl(vasp, 'whois.vp'), JSON.stringify(presentation));

    const result = await net(scratch(), 'credential', 'fetch', vasp.did);
    assert.equal(result.code, 2);
    assert.match(result.stdout, /presentation: NOT verified — Presentation carries no proof/);
  });

  it('refuses a presentation that names another holder', async () => {
    const lou = await createParty('lou.example.org');
    const vasp = await createParty('vasp.example.com');
    await issueAndPublish(lou, vasp);
    const presentation = presentationOf(vasp);
    presentation['holder'] = lou.did;
    web.replace(wellKnownUrl(vasp, 'whois.vp'), JSON.stringify(presentation));

    const result = await net(scratch(), 'credential', 'fetch', vasp.did);
    assert.equal(result.code, 1);
    assert.match(result.stderr, /declares holder/);
  });

  it('refuses to read a holder whose own DID log does not validate', async () => {
    const lou = await createParty('lou.example.org');
    const vasp = await createParty('vasp.example.com');
    await issueAndPublish(lou, vasp);
    web.replace(wellKnownUrl(vasp, 'did.jsonl'), tamperedLog(vasp));

    const result = await net(scratch(), 'credential', 'fetch', vasp.did);
    assert.equal(result.code, 1);
    assert.match(result.stderr, /failed validation/);
  });

  it('reports a holder that has published no presentation', async () => {
    const vasp = await createParty('vasp.example.com');
    const result = await net(scratch(), 'credential', 'fetch', vasp.did);
    assert.equal(result.code, 1);
    assert.match(result.stderr, /HTTP 404/);
  });

  it('skips a credential of an unrecognized type and still exits 0', async () => {
    const vasp = await createParty('vasp.example.com');
    const future = {
      '@context': ['https://www.w3.org/ns/credentials/v2'],
      id: 'urn:uuid:3f2c6a1e-0000-4000-8000-000000000001',
      type: ['VerifiableCredential', 'FutureCredential'],
      issuer: `did:webvh:${SCID}:future.example.net`,
      credentialSubject: { id: vasp.did },
    };
    const file = join(scratch(), 'future.json');
    writeFileSync(file, JSON.stringify(future));
    await jsonOf(vasp.root, 'credential', 'add', '--file', file);
    await jsonOf(vasp.root, 'whois', 'publish');

    const human = await net(scratch(), 'credential', 'fetch', vasp.did);
    assert.equal(human.code, 0, human.stderr);
    assert.match(human.stdout, /presentation: verified/);
    assert.match(human.stdout, /\(unrecognized type, skipped\)/);

    const machine = await net(scratch(), 'credential', 'fetch', vasp.did, '--json');
    assert.equal(machine.code, 0, machine.stderr);
    const result = parseJson(machine) as { credentials: { skipped?: boolean }[]; valid: unknown[] };
    assert.equal(result.credentials[0]?.skipped, true);
    assert.equal(result.valid.length, 0);
  });

  it('prints the whole verified result as JSON with exit 0', async () => {
    const lou = await createParty('lou.example.org');
    const vasp = await createParty('vasp.example.com');
    await issueAndPublish(lou, vasp);
    const peer = scratch();
    await otl(peer, 'trust', 'add', '--did', lou.did);

    const result = await net(peer, 'credential', 'fetch', vasp.did, '--json');
    assert.equal(result.code, 0, result.stderr);
    const parsed = parseJson(result) as {
      holder: string;
      presentationVerified: boolean;
      credentials: { valid: boolean; typeName: string }[];
      valid: unknown[];
    };
    assert.equal(parsed.holder, vasp.did);
    assert.equal(parsed.presentationVerified, true);
    assert.equal(parsed.credentials[0]?.typeName, 'OtlLeiCredential');
    assert.equal(parsed.credentials[0].valid, true);
    assert.equal(parsed.valid.length, 1);
  });

  it('prints the whole result as JSON and still exits 2 when a credential is invalid', async () => {
    const lou = await createParty('lou.example.org');
    const vasp = await createParty('vasp.example.com');
    await issueAndPublish(lou, vasp);

    const result = await net(scratch(), 'credential', 'fetch', vasp.did, '--json');
    assert.equal(result.code, 2);
    const parsed = parseJson(result) as {
      presentationVerified: boolean;
      valid: unknown[];
      credentials: { valid: boolean }[];
    };
    assert.equal(parsed.presentationVerified, true);
    assert.equal(parsed.valid.length, 0);
    assert.equal(parsed.credentials[0]?.valid, false);
  });

  it('requires the DID to fetch', async () => {
    const result = await otl(scratch(), 'credential', 'fetch');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /Missing required option --did/);
  });
});

// ---------------------------------------------------------------------------
// sign, verify
// ---------------------------------------------------------------------------

describe('CLI - sign and verify', () => {
  it('signs --message and verifies it against the key the DID publishes', async () => {
    const vasp = await createParty('vasp.example.com');
    await jsonOf(vasp.root, 'credential', 'add-issuance-key');
    const signed = await otl(vasp.root, 'sign', '--key', 'credential-issuance-key', '--message', 'hello');
    assert.equal(signed.code, 0, signed.stderr);
    assert.match(signed.stderr, /detached raw signature, not a spec-conformant DataIntegrityProof/);
    const signature = signed.stdout.trim();
    assert.notEqual(signature, '');

    const verified = await net(
      scratch(),
      'verify',
      '--did',
      vasp.did,
      '--key',
      'credential-issuance-key',
      '--signature',
      signature,
      '--message',
      'hello',
    );
    assert.equal(verified.code, 0, verified.stderr);
    assert.equal(verified.stdout.trim(), 'verified');
  });

  it('signs and verifies the contents of --file', async () => {
    const vasp = await createParty('vasp.example.com');
    await jsonOf(vasp.root, 'credential', 'add-issuance-key');
    const file = join(scratch(), 'message.txt');
    writeFileSync(file, 'a message from a file');

    const signed = await otl(vasp.root, 'sign', '--key', 'credential-issuance-key', '--file', file);
    assert.equal(signed.code, 0, signed.stderr);
    const verified = await net(
      scratch(),
      'verify',
      '--did',
      vasp.did,
      '--key',
      'credential-issuance-key',
      '--signature',
      signed.stdout.trim(),
      '--file',
      file,
    );
    assert.equal(verified.code, 0, verified.stderr);
    assert.equal(verified.stdout.trim(), 'verified');
  });

  it('reports NOT VERIFIED with exit 2 for a signature over a different message', async () => {
    const vasp = await createParty('vasp.example.com');
    await jsonOf(vasp.root, 'credential', 'add-issuance-key');
    const signed = await otl(vasp.root, 'sign', '--key', 'credential-issuance-key', '--message', 'hello');
    const verified = await net(
      scratch(),
      'verify',
      '--did',
      vasp.did,
      '--key',
      'credential-issuance-key',
      '--signature',
      signed.stdout.trim(),
      '--message',
      'goodbye',
    );
    assert.equal(verified.code, 2);
    assert.equal(verified.stdout.trim(), 'NOT VERIFIED');
    assert.match(verified.stderr, /Signature did not verify/);
  });

  it('emits JSON from sign and verify', async () => {
    const vasp = await createParty('vasp.example.com');
    await jsonOf(vasp.root, 'credential', 'add-issuance-key');
    const signed = await otl(
      vasp.root,
      'sign',
      '--key',
      'credential-issuance-key',
      '--message',
      'hello',
      '--json',
    );
    assert.equal(signed.code, 0, signed.stderr);
    const { signature } = parseJson(signed) as { signature: string };
    assert.deepEqual(parseJson(signed), {
      signature,
      keyLabel: 'credential-issuance-key',
      did: vasp.did,
    });

    const verified = await net(
      scratch(),
      'verify',
      '--did',
      vasp.did,
      '--key',
      'credential-issuance-key',
      '--signature',
      signature,
      '--message',
      'hello',
      '--json',
    );
    assert.equal(verified.code, 0, verified.stderr);
    assert.deepEqual(parseJson(verified), {
      verified: true,
      did: vasp.did,
      keyLabel: 'credential-issuance-key',
    });
  });

  it('accepts authentication only for a key the DID designates for authentication', async () => {
    const vasp = await createParty('vasp.example.com');
    await jsonOf(vasp.root, 'did', 'add-key', '--label', 'holder-auth', '--purpose', 'authentication');
    const signed = await otl(vasp.root, 'sign', '--key', 'holder-auth', '--message', 'hello');
    assert.equal(signed.code, 0, signed.stderr);
    const signature = signed.stdout.trim();

    const asAuthentication = await net(
      scratch(),
      'verify',
      '--did',
      vasp.did,
      '--key',
      'holder-auth',
      '--relationship',
      'authentication',
      '--signature',
      signature,
      '--message',
      'hello',
    );
    assert.equal(asAuthentication.code, 0, asAuthentication.stderr);
    assert.equal(asAuthentication.stdout.trim(), 'verified');

    // The same key is refused for assertion: a key held for one purpose is never
    // accepted for another (spec 3.2.1).
    const asAssertion = await net(
      scratch(),
      'verify',
      '--did',
      vasp.did,
      '--key',
      'holder-auth',
      '--signature',
      signature,
      '--message',
      'hello',
    );
    assert.equal(asAssertion.code, 1);
    assert.match(asAssertion.stderr, /under assertionMethod/);
  });

  it('refuses a key the DID designates only for key agreement', async () => {
    const vasp = await createParty('vasp.example.com');
    await jsonOf(vasp.root, 'did', 'add-key', '--label', 'agreement-key', '--curve', 'x25519');
    const result = await net(
      scratch(),
      'verify',
      '--did',
      vasp.did,
      '--key',
      'agreement-key',
      '--signature',
      'AAAA',
      '--message',
      'hello',
    );
    assert.equal(result.code, 1);
    assert.match(result.stderr, /under assertionMethod/);
  });

  it('rejects an unknown --relationship before fetching anything', async () => {
    const result = await net(
      scratch(),
      'verify',
      '--did',
      `did:webvh:${SCID}:vasp.example.com`,
      '--key',
      'authentication-key',
      '--signature',
      'AAAA',
      '--message',
      'hello',
      '--relationship',
      'keyAgreement',
    );
    assert.equal(result.code, 1);
    assert.match(result.stderr, /Invalid --relationship "keyAgreement"/);
    assert.deepEqual(web.requests, []);
  });

  it('refuses to sign without a key label, or without a message', async () => {
    const vasp = await createParty('vasp.example.com');
    const noKey = await otl(vasp.root, 'sign', '--message', 'hello');
    assert.equal(noKey.code, 1);
    assert.match(noKey.stderr, /Missing required option --key/);

    const noMessage = await otl(vasp.root, 'sign', '--key', 'authentication-key');
    assert.equal(noMessage.code, 1);
    assert.match(noMessage.stderr, /Provide the message with --message <text> or --file <path>/);
  });

  it('refuses to sign with a key label the DID does not hold', async () => {
    const vasp = await createParty('vasp.example.com');
    const result = await otl(vasp.root, 'sign', '--key', 'no-such-key', '--message', 'hello');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /no-such-key/);
  });

  it('requires --did, --key and --signature to verify', async () => {
    const noDid = await otl(
      scratch(),
      'verify',
      '--key',
      'authentication-key',
      '--signature',
      'AAAA',
      '--message',
      'x',
    );
    assert.equal(noDid.code, 1);
    assert.match(noDid.stderr, /Missing required option --did/);

    const noSignature = await otl(
      scratch(),
      'verify',
      '--did',
      LOU_DID,
      '--key',
      'authentication-key',
      '--message',
      'x',
    );
    assert.equal(noSignature.code, 1);
    assert.match(noSignature.stderr, /Missing required option --signature/);
  });
});

// ---------------------------------------------------------------------------
// encrypt, decrypt
// ---------------------------------------------------------------------------

describe('CLI - encrypt and decrypt', () => {
  /** A recipient with a key-agreement key, served under its own domain. */
  async function recipient(): Promise<Party> {
    const bob = await createParty('bob.example.net');
    await jsonOf(bob.root, 'did', 'add-key', '--label', 'agreement-key', '--curve', 'x25519');
    return bob;
  }

  /** The protected header of a compact JWE, decoded. */
  const headerOf = (jwe: string): Record<string, string> => {
    const [protectedHeader] = jwe.split('.');
    return JSON.parse(Buffer.from(protectedHeader ?? '', 'base64url').toString('utf8')) as Record<
      string,
      string
    >;
  };

  it('encrypts to the recipient key agreement key, and the recipient decrypts it', async () => {
    const bob = await recipient();
    const encrypted = await net(
      scratch(),
      'encrypt',
      '--did',
      bob.did,
      '--key',
      'agreement-key',
      '--message',
      'the secret',
      '--json',
    );
    assert.equal(encrypted.code, 0, encrypted.stderr);
    assert.match(encrypted.stderr, /PROVISIONAL/);
    const { jwe } = parseJson(encrypted) as { jwe: string };

    const decrypted = await otl(bob.root, 'decrypt', '--key', 'agreement-key', '--jwe', jwe, '--json');
    assert.equal(decrypted.code, 0, decrypted.stderr);
    assert.deepEqual(parseJson(decrypted), { plaintext: 'the secret' });
  });

  it('chooses a supported keyAgreement key when --key is omitted', async () => {
    const bob = await recipient();
    const result = await net(scratch(), 'encrypt', '--did', bob.did, '--message', 'hi', '--json');
    assert.equal(result.code, 0, result.stderr);
    const { jwe } = parseJson(result) as { jwe: string };
    assert.equal(headerOf(jwe)['kid'], `${bob.did}#agreement-key`);
  });

  it('refuses automatic key selection when the recipient lists no keyAgreement key', async () => {
    const vasp = await createParty('vasp.example.com');
    const result = await net(scratch(), 'encrypt', '--did', vasp.did, '--message', 'hi');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /lists no keyAgreement key of a supported type/);
  });

  it('records the sender, and the recipient key id, in the protected header', async () => {
    const bob = await recipient();
    const withSender = await net(
      scratch(),
      'encrypt',
      '--did',
      bob.did,
      '--key',
      'agreement-key',
      '--message',
      'hi',
      '--sender',
      'Alice',
      '--json',
    );
    assert.equal(withSender.code, 0, withSender.stderr);
    const header = headerOf((parseJson(withSender) as { jwe: string }).jwe);
    assert.equal(Buffer.from(header['apu'] ?? '', 'base64url').toString('utf8'), 'Alice');
    assert.equal(header['kid'], `${bob.did}#agreement-key`);

    const withoutSender = await net(
      scratch(),
      'encrypt',
      '--did',
      bob.did,
      '--key',
      'agreement-key',
      '--message',
      'hi',
      '--json',
    );
    assert.equal(withoutSender.code, 0, withoutSender.stderr);
    assert.equal(headerOf((parseJson(withoutSender) as { jwe: string }).jwe)['apu'], undefined);
  });

  it('encrypts the contents of --file and decrypts a JWE read from --file', async () => {
    const bob = await recipient();
    const message = join(scratch(), 'message.txt');
    writeFileSync(message, 'from a file');

    const encrypted = await net(
      scratch(),
      'encrypt',
      '--did',
      bob.did,
      '--key',
      'agreement-key',
      '--file',
      message,
    );
    assert.equal(encrypted.code, 0, encrypted.stderr);
    const jweFile = join(scratch(), 'message.jwe');
    writeFileSync(jweFile, encrypted.stdout.trim());

    const decrypted = await otl(bob.root, 'decrypt', '--key', 'agreement-key', '--file', jweFile);
    assert.equal(decrypted.code, 0, decrypted.stderr);
    assert.equal(decrypted.stdout.trim(), 'from a file');
  });

  it('refuses to decrypt with a key of the same DID that the message was not encrypted to', async () => {
    const bob = await recipient();
    await jsonOf(bob.root, 'did', 'add-key', '--label', 'other-agreement', '--curve', 'x25519');
    const encrypted = await net(
      scratch(),
      'encrypt',
      '--did',
      bob.did,
      '--key',
      'agreement-key',
      '--message',
      'secret',
      '--json',
    );
    const { jwe } = parseJson(encrypted) as { jwe: string };

    const result = await otl(bob.root, 'decrypt', '--key', 'other-agreement', '--jwe', jwe);
    assert.equal(result.code, 1);
    assert.equal(result.stdout, '');
  });

  it('refuses to decrypt with a key label the DID does not hold', async () => {
    const bob = await recipient();
    const encrypted = await net(
      scratch(),
      'encrypt',
      '--did',
      bob.did,
      '--key',
      'agreement-key',
      '--message',
      'secret',
      '--json',
    );
    const { jwe } = parseJson(encrypted) as { jwe: string };

    const result = await otl(bob.root, 'decrypt', '--key', 'no-such-key', '--jwe', jwe);
    assert.equal(result.code, 1);
    assert.match(result.stderr, /no-such-key/);
  });

  it('rejects input that is not a JWE compact serialization', async () => {
    const bob = await recipient();
    const result = await otl(bob.root, 'decrypt', '--key', 'agreement-key', '--jwe', 'not-a-jwe');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /Not a JWE Compact Serialization/);
  });

  it('requires --jwe or --file to decrypt', async () => {
    const bob = await recipient();
    const result = await otl(bob.root, 'decrypt', '--key', 'agreement-key');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /Provide the message with --jwe <text> or --file <path>/);
  });

  it('refuses to encrypt to a key the DID did not designate for key agreement', async () => {
    const vasp = await createParty('vasp.example.com');
    const result = await net(
      scratch(),
      'encrypt',
      '--did',
      vasp.did,
      '--key',
      'authentication-key',
      '--message',
      'secret',
    );
    assert.equal(result.code, 1);
    assert.match(result.stderr, /under keyAgreement/);
  });

  it('requires a message to encrypt', async () => {
    const bob = await recipient();
    const result = await net(scratch(), 'encrypt', '--did', bob.did, '--key', 'agreement-key');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /Provide the message with --message <text> or --file <path>/);
  });
});

// ---------------------------------------------------------------------------
// whois publish
// ---------------------------------------------------------------------------

describe('CLI - whois publish', () => {
  it('refuses to publish an empty presentation unless --allow-empty is given', async () => {
    const vasp = await createParty('vasp.example.com');
    const result = await otl(vasp.root, 'whois', 'publish');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /No credentials held, so the presentation would be empty/);
    assert.match(result.stderr, /--allow-empty/);
    assert.equal(existsSync(join(wellKnownDir(vasp), 'whois.vp')), false, 'nothing is written on refusal');
  });

  it('publishes an empty presentation with --allow-empty, proved by the authentication key', async () => {
    const vasp = await createParty('vasp.example.com');
    const result = await otl(vasp.root, 'whois', 'publish', '--allow-empty');
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stdout, /Published a presentation with 0 credential\(s\)/);
    assert.match(result.stdout, /serve at https:\/\/vasp\.example\.com\/\.well-known\/whois\.vp/);
    assert.match(result.stdout, /otl did add-service/);
    assert.doesNotMatch(result.stderr, /PROVISIONAL/);

    const presentation = presentationOf(vasp);
    assert.equal(presentation['holder'], vasp.did);
    assert.deepEqual(presentation['verifiableCredential'], []);
    const proof = presentation['proof'] as { proofPurpose: string; verificationMethod: string };
    assert.equal(proof.proofPurpose, 'authentication');
    assert.equal(proof.verificationMethod, `${vasp.did}#authentication-key`);
  });

  it('publishes every credential the DID holds, and reports the count', async () => {
    const lou = await createParty('lou.example.org');
    const vasp = await createParty('vasp.example.com');
    const credential = await issueAndPublish(lou, vasp);

    const presentation = presentationOf(vasp);
    const included = presentation['verifiableCredential'] as { id: string }[];
    assert.deepEqual(
      included.map((c) => c.id),
      [credential.id],
    );

    const again = (await jsonOf(vasp.root, 'whois', 'publish')) as { credentials: number; holder: string };
    assert.equal(again.credentials, 1);
    assert.equal(again.holder, vasp.did);
  });

  it('signs with the key named by --vp-key, and reports it', async () => {
    const vasp = await createParty('vasp.example.com');
    await jsonOf(vasp.root, 'did', 'add-key', '--label', 'holder-auth', '--purpose', 'authentication');

    const result = await otl(
      vasp.root,
      'whois',
      'publish',
      '--allow-empty',
      '--vp-key',
      'holder-auth',
      '--json',
    );
    assert.equal(result.code, 0, result.stderr);
    assert.deepEqual(parseJson(result), {
      holder: vasp.did,
      credentials: 0,
      path: join(wellKnownDir(vasp), 'whois.vp'),
      vpKey: 'holder-auth',
    });
    const proof = presentationOf(vasp)['proof'] as { verificationMethod: string };
    assert.equal(proof.verificationMethod, `${vasp.did}#holder-auth`);
  });

  it('refuses a --vp-key not listed under authentication', async () => {
    const vasp = await createParty('vasp.example.com');
    const result = await otl(vasp.root, 'whois', 'publish', '--allow-empty', '--vp-key', 'nope');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /#nope is not listed under authentication/);
  });

  it('a presentation signed with --vp-key verifies when another party fetches it', async () => {
    const vasp = await createParty('vasp.example.com');
    await jsonOf(vasp.root, 'did', 'add-key', '--label', 'holder-auth', '--purpose', 'authentication');
    await jsonOf(vasp.root, 'whois', 'publish', '--allow-empty', '--vp-key', 'holder-auth');

    const result = await net(scratch(), 'credential', 'fetch', vasp.did);
    assert.equal(result.code, 0, result.stdout);
    assert.match(result.stdout, /presentation: verified/);
  });
});

// ---------------------------------------------------------------------------
// credential add, credential held
// ---------------------------------------------------------------------------

describe('CLI - credential add and held', () => {
  it('stores a credential issued to this DID and lists it with its type and issuer', async () => {
    const lou = await createParty('lou.example.org');
    const vasp = await createParty('vasp.example.com');
    const credential = await issueAndPublish(lou, vasp);

    const held = await otl(vasp.root, 'credential', 'held');
    assert.equal(held.code, 0, held.stderr);
    assert.ok(held.stdout.split('\n').includes(credential.id), `expected a line naming ${credential.id}`);
    assert.match(held.stdout, /^ {2}type: {3}VerifiableCredential, OtlLeiCredential$/m);
    assert.ok(held.stdout.split('\n').includes(`  issuer: ${lou.did}`), 'expected the issuer line');

    const machine = parseJson(await otl(vasp.root, 'credential', 'held', '--json')) as { id: string }[];
    assert.deepEqual(
      machine.map((c) => c.id),
      [credential.id],
    );
  });

  it('reports a stored credential as JSON with its recognized type and path', async () => {
    const lou = await createParty('lou.example.org');
    const vasp = await createParty('vasp.example.com');
    await jsonOf(lou.root, 'credential', 'add-issuance-key');
    const issued = (await jsonOf(
      lou.root,
      'credential',
      'issue',
      '--lei',
      LEI,
      '--subject',
      vasp.did,
      '--gleif-file',
      GLEIF_FILE,
    )) as { credential: { id: string } };
    const file = join(scratch(), 'credential.json');
    writeFileSync(file, JSON.stringify(issued.credential));

    const stored = (await jsonOf(vasp.root, 'credential', 'add', '--file', file)) as {
      stored: string;
      type: string | null;
      path: string;
    };
    assert.equal(stored.stored, issued.credential.id);
    assert.equal(stored.type, 'OtlLeiCredential');
    assert.equal(existsSync(stored.path), true);
  });

  it('stores a credential of an unrecognized type with a note, and still publishes it', async () => {
    const vasp = await createParty('vasp.example.com');
    const future = {
      id: 'urn:uuid:3f2c6a1e-0000-4000-8000-000000000002',
      type: ['VerifiableCredential', 'FutureCredential'],
      issuer: `did:webvh:${SCID}:future.example.net`,
      credentialSubject: { id: vasp.did },
    };
    const file = join(scratch(), 'future.json');
    writeFileSync(file, JSON.stringify(future));

    const human = await otl(vasp.root, 'credential', 'add', '--file', file);
    assert.equal(human.code, 0, human.stderr);
    assert.match(human.stdout, /type not recognized — it will still be published/);

    const machine = (await jsonOf(vasp.root, 'credential', 'add', '--file', file)) as { type: unknown };
    assert.equal(machine.type, null);
  });

  it('names the recognized type in the human confirmation', async () => {
    const lou = await createParty('lou.example.org');
    const vasp = await createParty('vasp.example.com');
    await jsonOf(lou.root, 'credential', 'add-issuance-key');
    const issued = (await jsonOf(
      lou.root,
      'credential',
      'issue',
      '--lei',
      LEI,
      '--subject',
      vasp.did,
      '--gleif-file',
      GLEIF_FILE,
    )) as { credential: { id: string } };
    const file = join(scratch(), 'credential.json');
    writeFileSync(file, JSON.stringify(issued.credential));

    const result = await otl(vasp.root, 'credential', 'add', '--file', file);
    assert.equal(result.code, 0, result.stderr);
    assert.equal(result.stdout, `Stored ${issued.credential.id} (OtlLeiCredential)\n`);
  });

  it('lists a held credential that has no type, rather than failing', async () => {
    const vasp = await createParty('vasp.example.com');
    const untyped = {
      id: 'urn:uuid:3f2c6a1e-0000-4000-8000-000000000004',
      issuer: `did:webvh:${SCID}:future.example.net`,
      credentialSubject: { id: vasp.did },
    };
    const file = join(scratch(), 'untyped.json');
    writeFileSync(file, JSON.stringify(untyped));
    await jsonOf(vasp.root, 'credential', 'add', '--file', file);

    const held = await otl(vasp.root, 'credential', 'held');
    assert.equal(held.code, 0, held.stderr);
    assert.match(held.stdout, /^urn:uuid:3f2c6a1e-0000-4000-8000-000000000004$/m);
    assert.match(held.stdout, /^ {2}type: {3}$/m);
  });

  it('lists nothing when no credential is held, in both modes', async () => {
    const vasp = await createParty('vasp.example.com');
    const human = await otl(vasp.root, 'credential', 'held');
    assert.equal(human.code, 0, human.stderr);
    assert.match(human.stdout, /No credentials held\. Add one with: otl credential add --file <path>/);
    assert.deepEqual(parseJson(await otl(vasp.root, 'credential', 'held', '--json')), []);
  });

  it('refuses a file that is not JSON', async () => {
    const vasp = await createParty('vasp.example.com');
    const file = join(scratch(), 'broken.json');
    writeFileSync(file, '{ not json');
    const result = await otl(vasp.root, 'credential', 'add', '--file', file);
    assert.equal(result.code, 1);
    assert.match(result.stderr, /is not valid JSON/);
  });

  it('refuses a credential without a string id', async () => {
    const vasp = await createParty('vasp.example.com');
    for (const missing of [
      { credentialSubject: { id: vasp.did } },
      { id: 42, credentialSubject: { id: vasp.did } },
    ]) {
      const file = join(scratch(), 'no-id.json');
      writeFileSync(file, JSON.stringify(missing));
      const result = await otl(vasp.root, 'credential', 'add', '--file', file);
      assert.equal(result.code, 1);
      assert.match(result.stderr, /has no "id"; refusing to store it/);
    }
  });

  it('refuses a credential issued to someone other than this DID, and says how to choose another DID', async () => {
    const vasp = await createParty('vasp.example.com');
    const file = join(scratch(), 'about-someone-else.json');
    writeFileSync(
      file,
      JSON.stringify({
        id: 'urn:uuid:3f2c6a1e-0000-4000-8000-000000000003',
        credentialSubject: { id: LOU_DID },
      }),
    );
    const result = await otl(vasp.root, 'credential', 'add', '--file', file);
    assert.equal(result.code, 1);
    assert.match(result.stderr, /names ".+" as its subject, not did:webvh/);
    assert.match(result.stderr, /Use --did to select another local DID/);
  });

  it('requires --file', async () => {
    const vasp = await createParty('vasp.example.com');
    const result = await otl(vasp.root, 'credential', 'add');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /Missing required option --file/);
  });
});

// ---------------------------------------------------------------------------
// export
// ---------------------------------------------------------------------------

describe('CLI - export', () => {
  it('lists the files to upload and where each one is served', async () => {
    const vasp = await createParty('vasp.example.com');
    await otl(vasp.root, 'whois', 'publish', '--allow-empty');

    const result = await otl(vasp.root, 'export');
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stdout, /Export tree for did:webvh:/);
    assert.match(result.stdout, /^ {4}\.well-known\/whois\.vp$/m);
    assert.match(
      result.stdout,
      /https:\/\/vasp\.example\.com\/\.well-known\/did\.jsonl {2}serves did\.jsonl/,
    );
    assert.match(result.stdout, /https:\/\/vasp\.example\.com\/\.well-known\/did\.json {3}serves did\.json/);
  });

  it('describes the export tree as JSON', async () => {
    const vasp = await createParty('vasp.example.com');
    await otl(vasp.root, 'whois', 'publish', '--allow-empty');

    const result = await otl(vasp.root, 'export', '--json');
    assert.equal(result.code, 0, result.stderr);
    const parsed = parseJson(result) as { did: string; exportDir: string; files: string[] };
    assert.equal(parsed.did, vasp.did);
    assert.equal(parsed.exportDir, vasp.exportDir);
    assert.deepEqual([...parsed.files].sort(), [
      '.well-known/did.json',
      '.well-known/did.jsonl',
      '.well-known/whois.vp',
    ]);
  });

  it('refuses to report an export tree that contains key material', async () => {
    const vasp = await createParty('vasp.example.com');
    mkdirSync(join(vasp.exportDir, 'keys'), { recursive: true });
    writeFileSync(join(vasp.exportDir, 'keys', 'x.pem'), '-----BEGIN PRIVATE KEY-----\n');
    writeFileSync(join(wellKnownDir(vasp), 'server.key'), 'secret');

    const result = await otl(vasp.root, 'export');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /Refusing to report an export tree containing key material/);
    assert.match(result.stderr, /keys\/x\.pem/);
    assert.match(result.stderr, /\.well-known\/server\.key/);
    assert.doesNotMatch(result.stdout, /did\.jsonl/, 'no file list is printed on refusal');
  });
});

// ---------------------------------------------------------------------------
// serve
// ---------------------------------------------------------------------------

describe('CLI - serve', () => {
  it('refuses to start without both --cert and --key, and shows how to make a certificate', async () => {
    const vasp = await createParty('vasp.example.com');
    const result = await otl(vasp.root, 'serve', '--cert', 'only-the-cert.pem');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /serve requires --cert <path> and --key <path>/);
    assert.match(result.stderr, /openssl req -x509/);
    assert.match(result.stderr, /CN=vasp\.example\.com/);
  });

  it('serves did.jsonl as application/jsonl, byte for byte, and forbids caching', TLS_OPTIONS, async () => {
    const vasp = await createParty('vasp.example.com');
    const served = await startServe(vasp.root);

    const reply = await get(served, '/.well-known/did.jsonl');
    assert.equal(reply.status, 200);
    assert.equal(reply.headers['content-type'], 'application/jsonl');
    assert.equal(reply.headers['cache-control'], 'no-store');
    assert.equal(reply.body, readFileSync(join(wellKnownDir(vasp), 'did.jsonl'), 'utf8'));
  });

  it('serves whois.vp as application/vp', TLS_OPTIONS, async () => {
    const vasp = await createParty('vasp.example.com');
    await otl(vasp.root, 'whois', 'publish', '--allow-empty');
    const served = await startServe(vasp.root);

    const reply = await get(served, '/.well-known/whois.vp');
    assert.equal(reply.status, 200);
    assert.equal(reply.headers['content-type'], 'application/vp');
    assert.equal(reply.body, readFileSync(join(wellKnownDir(vasp), 'whois.vp'), 'utf8'));
  });

  it('serves every other file as application/json', TLS_OPTIONS, async () => {
    const vasp = await createParty('vasp.example.com');
    const served = await startServe(vasp.root);

    const reply = await get(served, '/.well-known/did.json');
    assert.equal(reply.status, 200);
    assert.equal(reply.headers['content-type'], 'application/json');
    assert.equal(reply.body, readFileSync(join(wellKnownDir(vasp), 'did.json'), 'utf8'));
  });

  it('ignores the query string when choosing the file', TLS_OPTIONS, async () => {
    const vasp = await createParty('vasp.example.com');
    const served = await startServe(vasp.root);

    const reply = await get(served, '/.well-known/did.json?cache-buster=1');
    assert.equal(reply.status, 200);
    assert.equal(reply.headers['content-type'], 'application/json');
  });

  it('answers 404 for a missing file, and for a directory', TLS_OPTIONS, async () => {
    const vasp = await createParty('vasp.example.com');
    const served = await startServe(vasp.root);

    for (const path of ['/.well-known/missing.json', '/.well-known', '/']) {
      const reply = await get(served, path);
      assert.equal(reply.status, 404, path);
      assert.equal(reply.body, 'Not found', path);
    }
  });

  it('answers 403 for a request target that climbs out of the export tree', TLS_OPTIONS, async () => {
    const vasp = await createParty('vasp.example.com');
    const secret = 'planted outside the export tree';
    writeFileSync(join(vasp.root, 'outside.txt'), secret);
    const served = await startServe(vasp.root);

    // An absolute-form target is the one shape where the normalised path still
    // climbs above the export root, so it reaches the containment check.
    const reply = await get(served, 'https://localhost/../../../../../outside.txt');
    assert.equal(reply.status, 403);
    assert.equal(reply.body, 'Forbidden');
    assert.ok(!reply.body.includes(secret));
  });

  it('never serves a file outside the tree for encoded traversal, and answers 404', TLS_OPTIONS, async () => {
    const vasp = await createParty('vasp.example.com');
    const secret = 'planted outside the export tree';
    writeFileSync(join(vasp.root, 'outside.txt'), secret);
    const served = await startServe(vasp.root);

    // Decoding happens before normalisation, and normalising an absolute path
    // drops any `..` above its root. So these land back inside the export tree,
    // where nothing is found, rather than reaching the containment check.
    for (const path of [
      '/..%2f..%2f..%2foutside.txt',
      '/%2e%2e/%2e%2e/%2e%2e/outside.txt',
      '/..%2f..%2fetc%2fpasswd',
    ]) {
      const reply = await get(served, path);
      assert.equal(reply.status, 404, path);
      assert.ok(!reply.body.includes(secret), path);
    }
  });

  it('answers 400 for a malformed percent-encoding', TLS_OPTIONS, async () => {
    const vasp = await createParty('vasp.example.com');
    const served = await startServe(vasp.root);

    const reply = await get(served, '/%E0%A4%A');
    assert.equal(reply.status, 400);
    assert.equal(reply.body, 'Bad request');
  });

  it(
    'reports an unreadable --cert as an error, not a stack trace',
    {
      todo: 'readFileSync throws ENOENT, which run() does not map to a CliError, so the user gets a stack trace',
    },
    async () => {
      const vasp = await createParty('vasp.example.com');
      const result = await otl(
        vasp.root,
        'serve',
        '--cert',
        join(vasp.root, 'missing.crt'),
        '--key',
        join(vasp.root, 'missing.key'),
      );
      assert.equal(result.code, 1);
      assert.match(result.stderr, /missing\.crt/);
    },
  );
});
