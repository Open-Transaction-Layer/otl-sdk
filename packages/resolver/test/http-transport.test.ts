import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { getDefaultAutoSelectFamily, setDefaultAutoSelectFamily } from 'node:net';
import { createServer, type Server } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { FetchError, fetchJson, fetchText, type ResolvedAddress } from '../src/index.ts';

// ---------------------------------------------------------------------------
// Transport paths that do not need a network: every name is resolved by an
// injected `lookup`, and every body comes from an injected `fetch`.
// ---------------------------------------------------------------------------

const PUBLIC_ADDRESS = '93.184.216.34';

function fetchReturning(response: () => Response): typeof globalThis.fetch {
  return () => Promise.resolve(response());
}

function errorOf(error: unknown): FetchError {
  assert.ok(error instanceof FetchError, `expected a FetchError, got ${String(error)}`);
  return error;
}

describe('fetch input and connection-time checks', () => {
  it('refuses a string that is not a URL at all', async () => {
    await assert.rejects(
      () => fetchText('not a url'),
      (error: unknown) => {
        assert.match(errorOf(error).message, /"not a url" is not a valid URL/);
        return true;
      },
    );
  });

  it('refuses a name that resolves privately when the URL names a port', async () => {
    // The port takes the explicit-port branch of the connection options, and
    // the private answer must still be refused on that path.
    await assert.rejects(
      () =>
        fetchText('https://evil.example.com:8443/x', {
          lookup: () => Promise.resolve([{ address: '10.0.0.5', family: 4 }]),
        }),
      (error: unknown) => {
        const failure = errorOf(error);
        assert.match(failure.message, /"evil\.example\.com" resolves to 10\.0\.0\.5/);
        assert.equal(failure.url, 'https://evil.example.com:8443/x');
        return true;
      },
    );
  });

  it('refuses a name whose resolution fails, keeping the resolver error as the cause', async () => {
    const dnsFailure = Object.assign(new Error('getaddrinfo ENOTFOUND evil.example.com'), {
      code: 'ENOTFOUND',
    });
    await assert.rejects(
      () => fetchText('https://evil.example.com/x', { lookup: () => Promise.reject(dnsFailure) }),
      (error: unknown) => {
        const failure = errorOf(error);
        assert.match(
          failure.message,
          /^Could not fetch "https:\/\/evil\.example\.com\/x": getaddrinfo ENOTFOUND/,
        );
        assert.equal(failure.cause, dnsFailure);
        return true;
      },
    );
  });

  it('abandons a lookup that is still pending at the timeout, and never connects', async () => {
    // The lookup answers a public address only after the timeout has fired.
    // The request is already abandoned by then, so the connection is never
    // made; the answer is consumed without dialling anything.
    const slow = () =>
      new Promise<readonly ResolvedAddress[]>((resolve) => {
        setTimeout(() => {
          resolve([{ address: PUBLIC_ADDRESS, family: 4 }]);
        }, 150);
      });
    await assert.rejects(
      () => fetchText('https://slow.example.com/x', { lookup: slow, timeoutMs: 20 }),
      (error: unknown) => {
        assert.match(
          errorOf(error).message,
          /Timed out after 20ms fetching "https:\/\/slow\.example\.com\/x"/,
        );
        return true;
      },
    );
  });

  it('takes the single-address lookup contract when the runtime does not select between families', async () => {
    // With automatic family selection off, the runtime asks for one address and
    // not a list. The request is abandoned first, so the answer is delivered to
    // a socket that has already given up and nothing is dialled.
    const previous = getDefaultAutoSelectFamily();
    setDefaultAutoSelectFamily(false);
    try {
      let deliver: () => void = () => undefined;
      const delivered = new Promise<void>((resolve) => {
        deliver = resolve;
      });
      const late = () =>
        new Promise<readonly ResolvedAddress[]>((resolve) => {
          setTimeout(() => {
            resolve([{ address: PUBLIC_ADDRESS, family: 4 }]);
            deliver();
          }, 60);
        });
      await assert.rejects(
        () => fetchText('https://single.example.com/x', { lookup: late, timeoutMs: 20 }),
        /Timed out after 20ms/,
      );
      await delivered;
    } finally {
      setDefaultAutoSelectFamily(previous);
    }
  });

  it('still refuses when a fetch rejects with no reason at all', async () => {
    // A rejection with no Error behind it must never come back as a response.
    // The error type here is not a FetchError; that is reported separately.
    const nothing: typeof globalThis.fetch = () =>
      // eslint-disable-next-line @typescript-eslint/prefer-promise-reject-errors -- a rejection with no reason is the case under test
      Promise.reject(undefined);
    await assert.rejects(() => fetchText('https://vasp.example.com/x', { fetch: nothing }));
  });

  it('reports a fetch that rejects outright with the rejection as the cause', async () => {
    const network = new Error('socket hang up');
    const failing = (() => Promise.reject(network)) as unknown as typeof globalThis.fetch;
    await assert.rejects(
      () => fetchText('https://vasp.example.com/x', { fetch: failing }),
      (error: unknown) => {
        const failure = errorOf(error);
        assert.equal(failure.message, 'Could not fetch "https://vasp.example.com/x": socket hang up');
        assert.equal(failure.cause, network);
        return true;
      },
    );
  });

  it('turns a stalled body into a timeout when the transport ties the body to the abort signal', async () => {
    const stalled = ((_input: unknown, init?: { signal?: AbortSignal }) => {
      const signal = init?.signal;
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode('{"partial"'));
          signal?.addEventListener('abort', () => {
            controller.error(Object.assign(new Error('aborted'), { name: 'AbortError' }));
          });
        },
      });
      return Promise.resolve(new Response(body, { status: 200 }));
    }) as unknown as typeof globalThis.fetch;

    await assert.rejects(
      () => fetchText('https://vasp.example.com/slow-body', { fetch: stalled, timeoutMs: 20 }),
      (error: unknown) => {
        assert.match(errorOf(error).message, /Timed out after 20ms/);
        return true;
      },
    );
  });

  it('reports a body that fails part-way through, as a fetch failure', async () => {
    const broken = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('{"a":'));
        controller.error(new Error('connection reset'));
      },
    });
    await assert.rejects(
      () =>
        fetchText('https://vasp.example.com/reset', {
          fetch: fetchReturning(() => new Response(broken, { status: 200 })),
        }),
      (error: unknown) => {
        assert.match(
          errorOf(error).message,
          /^Could not fetch "https:\/\/vasp\.example\.com\/reset": connection reset/,
        );
        return true;
      },
    );
  });
});

describe('response handling', () => {
  const url = 'https://vasp.example.com/.well-known/did.json';

  it('accepts any 2xx status, not only 200', async () => {
    const text = await fetchText(url, {
      fetch: fetchReturning(() => new Response('created', { status: 201 })),
    });
    assert.equal(text, 'created');
  });

  it('names the location of a redirect it refuses to follow', async () => {
    await assert.rejects(
      () =>
        fetchText(url, {
          fetch: fetchReturning(
            () =>
              new Response(null, { status: 307, headers: { location: 'https://internal.example/admin' } }),
          ),
        }),
      (error: unknown) => {
        const failure = errorOf(error);
        assert.match(
          failure.message,
          /Refusing to follow a redirect from ".*" to "https:\/\/internal\.example\/admin"/,
        );
        assert.equal(failure.status, 307);
        return true;
      },
    );
  });

  it('says a redirect with no location names no target', async () => {
    await assert.rejects(
      () => fetchText(url, { fetch: fetchReturning(() => new Response(null, { status: 301 })) }),
      (error: unknown) => {
        const failure = errorOf(error);
        assert.match(failure.message, /to "an unspecified location"/);
        assert.equal(failure.status, 301);
        return true;
      },
    );
  });

  it('reports a server error with its status', async () => {
    await assert.rejects(
      () => fetchText(url, { fetch: fetchReturning(() => new Response('boom', { status: 500 })) }),
      (error: unknown) => {
        const failure = errorOf(error);
        assert.equal(failure.message, `HTTP 500 fetching "${url}"`);
        assert.equal(failure.status, 500);
        return true;
      },
    );
  });

  it('returns an empty text for a bodyless response', async () => {
    for (const status of [204, 205]) {
      const text = await fetchText(url, { fetch: fetchReturning(() => new Response(null, { status })) });
      assert.equal(text, '', `status ${String(status)}`);
    }
  });

  it('treats a 200 with no body as an empty document, which is not valid JSON', async () => {
    const empty = fetchReturning(() => new Response(null, { status: 200 }));
    assert.equal(await fetchText(url, { fetch: empty }), '');
    await assert.rejects(
      () => fetchJson(url, { fetch: empty }),
      (error: unknown) => {
        assert.match(errorOf(error).message, /did not return valid JSON/);
        return true;
      },
    );
  });

  it('accepts a body of exactly the byte cap, and refuses one byte more', async () => {
    const exact = await fetchText(url, {
      fetch: fetchReturning(() => new Response('x'.repeat(10), { status: 200 })),
      maxBytes: 10,
    });
    assert.equal(exact.length, 10);

    await assert.rejects(
      () =>
        fetchText(url, {
          fetch: fetchReturning(() => new Response('x'.repeat(11), { status: 200 })),
          maxBytes: 10,
        }),
      /exceeded the 10-byte limit/,
    );
  });

  it('refuses a streamed body that exceeds the cap without any Content-Length to check', async () => {
    const chunks = ['a'.repeat(600), 'b'.repeat(600)];
    const streamed = new ReadableStream<Uint8Array>({
      start(controller) {
        for (const chunk of chunks) controller.enqueue(new TextEncoder().encode(chunk));
        controller.close();
      },
    });
    await assert.rejects(
      () =>
        fetchText(url, {
          fetch: fetchReturning(() => new Response(streamed, { status: 200 })),
          maxBytes: 1000,
        }),
      (error: unknown) => {
        assert.match(errorOf(error).message, /exceeded the 1000-byte limit/);
        return true;
      },
    );
  });

  it('accepts a declared length exactly at the cap', async () => {
    const declared = await fetchText(url, {
      fetch: fetchReturning(
        () => new Response('x'.repeat(10), { status: 200, headers: { 'content-length': '10' } }),
      ),
      maxBytes: 10,
    });
    assert.equal(declared.length, 10);
  });

  it('refuses a declared length above the cap even when the body is small', async () => {
    // Content-Length is what the server claims; the refusal must not depend on
    // the claim being true, so it fires before any of the body is read.
    await assert.rejects(
      () =>
        fetchText(url, {
          fetch: fetchReturning(
            () => new Response('tiny', { status: 200, headers: { 'content-length': '5000' } }),
          ),
          maxBytes: 1000,
        }),
      (error: unknown) => {
        assert.match(errorOf(error).message, /declares 5000 bytes, above the 1000-byte limit/);
        return true;
      },
    );
  });

  it('ignores a Content-Length that is not a number and falls back to counting the body', async () => {
    const text = await fetchText(url, {
      fetch: fetchReturning(
        () => new Response('small', { status: 200, headers: { 'content-length': 'many' } }),
      ),
      maxBytes: 1000,
    });
    assert.equal(text, 'small');
  });

  it('counts the real body when Content-Length understates it', async () => {
    // A lying Content-Length must not let an oversize body through.
    await assert.rejects(
      () =>
        fetchText(url, {
          fetch: fetchReturning(
            () => new Response('x'.repeat(2000), { status: 200, headers: { 'content-length': '5' } }),
          ),
          maxBytes: 1000,
        }),
      /exceeded the 1000-byte limit/,
    );
  });

  it('decodes the body as UTF-8 across chunk boundaries', async () => {
    const bytes = new TextEncoder().encode('{"name":"Müller ✓"}');
    const split = Math.floor(bytes.length / 2);
    const streamed = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(bytes.slice(0, split));
        controller.enqueue(bytes.slice(split));
        controller.close();
      },
    });
    const parsed = await fetchJson<{ name: string }>(url, {
      fetch: fetchReturning(() => new Response(streamed, { status: 200 })),
    });
    assert.equal(parsed.name, 'Müller ✓');
  });
});

// ---------------------------------------------------------------------------
// The default transport against a real TLS server. The transport refuses
// private addresses, so these run with the guard turned off for localhost and
// reach Node's own fetch. Trust for the throwaway certificate comes from
// NODE_EXTRA_CA_CERTS, which only takes effect at process start, so the
// requests are made by a child process that is started with it.
// ---------------------------------------------------------------------------

function opensslAvailable(): boolean {
  try {
    execFileSync('openssl', ['version'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

const CHILD_SCRIPT = `
import { writeFileSync } from 'node:fs';
const { fetchText, fetchJson } = await import(process.env.OTL_HTTP_MODULE);
const base = process.env.OTL_BASE;
const cases = JSON.parse(process.env.OTL_CASES);
const results = {};
for (const item of cases) {
  const read = item.json ? fetchJson : fetchText;
  try {
    const value = await read(base + item.path, { blockPrivateAddresses: false, maxBytes: 1000, timeoutMs: 400 });
    results[item.name] = { ok: true, value };
  } catch (error) {
    results[item.name] = { ok: false, name: error.name, message: error.message, status: error.status };
  }
}
writeFileSync(process.env.OTL_OUT, JSON.stringify(results));
process.exit(0);
`;

const CASES = [
  { name: 'json', path: '/json', json: true },
  { name: 'text', path: '/text' },
  { name: 'exact-cap', path: '/exact-cap' },
  { name: 'redirect', path: '/redirect' },
  { name: 'missing', path: '/missing' },
  { name: 'server-error', path: '/server-error' },
  { name: 'no-content', path: '/no-content' },
  { name: 'bad-json', path: '/bad-json', json: true },
  { name: 'chunked-oversize', path: '/chunked-oversize' },
  { name: 'declared-oversize', path: '/declared-oversize' },
  { name: 'never-answers', path: '/never-answers' },
];

describe(
  'default transport over a real local TLS server',
  { skip: opensslAvailable() ? false : 'openssl is not installed' },
  () => {
    let dir = '';
    let server: Server;
    let base = '';
    let outcomes: Record<
      string,
      { ok: boolean; value?: unknown; name?: string; message?: string; status?: number }
    > = {};
    const hanging: { end: () => void }[] = [];

    before(async () => {
      dir = mkdtempSync(join(tmpdir(), 'otl-http-transport-'));
      const keyPath = join(dir, 'key.pem');
      const certPath = join(dir, 'cert.pem');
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

      server = createServer(
        { key: readFileSync(keyPath), cert: readFileSync(certPath) },
        (request, response) => {
          // One request per connection, so the child process can exit promptly.
          response.setHeader('Connection', 'close');
          switch (request.url) {
            case '/json':
              response.end('{"id":"did:example:1"}');
              return;
            case '/text':
              response.end('plain text');
              return;
            case '/exact-cap':
              response.end('x'.repeat(1000));
              return;
            case '/redirect':
              response.writeHead(302, { location: 'https://elsewhere.example/' });
              response.end();
              return;
            case '/missing':
              response.writeHead(404);
              response.end('not here');
              return;
            case '/server-error':
              response.writeHead(500);
              response.end('broken');
              return;
            case '/no-content':
              response.writeHead(204);
              response.end();
              return;
            case '/bad-json':
              response.end('not json at all');
              return;
            case '/chunked-oversize':
              // No Content-Length, so the cap is only enforced while reading.
              for (let i = 0; i < 4; i++) response.write('y'.repeat(400));
              response.end();
              return;
            case '/declared-oversize':
              response.writeHead(200, { 'content-length': '99999' });
              response.end('z'.repeat(99999));
              return;
            case '/never-answers':
              hanging.push({ end: () => response.destroy() });
              return;
            case undefined:
            default:
              response.writeHead(400);
              response.end();
          }
        },
      );
      await new Promise<void>((resolve) => {
        server.listen(0, 'localhost', () => {
          resolve();
        });
      });
      const address = server.address();
      const port = typeof address === 'object' && address !== null ? address.port : 0;
      base = `https://localhost:${String(port)}`;

      const module = new URL('../src/http.ts', import.meta.url).href;
      await new Promise<void>((resolve, reject) => {
        execFile(
          process.execPath,
          ['--experimental-strip-types', '--input-type=module', '-e', CHILD_SCRIPT],
          {
            timeout: 60_000,
            env: {
              ...process.env,
              NODE_EXTRA_CA_CERTS: certPath,
              OTL_HTTP_MODULE: module,
              OTL_BASE: base,
              OTL_CASES: JSON.stringify(CASES),
              OTL_OUT: join(dir, 'results.json'),
            },
          },
          (error) => {
            if (error) {
              reject(error instanceof Error ? error : new Error(String(error)));
              return;
            }
            outcomes = JSON.parse(readFileSync(join(dir, 'results.json'), 'utf8')) as typeof outcomes;
            resolve();
          },
        );
      });
    });

    after(async () => {
      for (const pending of hanging) pending.end();
      server.closeAllConnections();
      await new Promise<void>((resolve) => {
        server.close(() => {
          resolve();
        });
      });
      rmSync(dir, { recursive: true, force: true });
    });

    it('returns a parsed JSON body from a real TLS connection', () => {
      assert.deepEqual(outcomes['json'], { ok: true, value: { id: 'did:example:1' } });
    });

    it('returns a text body', () => {
      assert.deepEqual(outcomes['text'], { ok: true, value: 'plain text' });
    });

    it('accepts a body exactly at the cap over a real socket', () => {
      const exact = outcomes['exact-cap']?.value;
      assert.equal(outcomes['exact-cap']?.ok, true);
      assert.equal(typeof exact === 'string' ? exact.length : -1, 1000);
    });

    it('refuses a real 302 and names the location', () => {
      const outcome = outcomes['redirect'];
      assert.equal(outcome?.ok, false);
      assert.equal(outcome.name, 'FetchError');
      assert.match(
        outcome.message ?? '',
        /Refusing to follow a redirect .* to "https:\/\/elsewhere\.example\/"/,
      );
      assert.equal(outcome.status, 302);
    });

    it('reports a real 404 with its status', () => {
      assert.equal(outcomes['missing']?.message, `HTTP 404 fetching "${base}/missing"`);
      assert.equal(outcomes['missing'].status, 404);
    });

    it('reports a real 500 with its status', () => {
      assert.equal(outcomes['server-error']?.status, 500);
      assert.match(outcomes['server-error'].message ?? '', /HTTP 500/);
    });

    it('returns an empty body for a real 204', () => {
      assert.deepEqual(outcomes['no-content'], { ok: true, value: '' });
    });

    it('reports a real non-JSON body as invalid JSON', () => {
      assert.equal(outcomes['bad-json']?.ok, false);
      assert.match(outcomes['bad-json'].message ?? '', /did not return valid JSON/);
    });

    it('abandons a real chunked body that exceeds the cap', () => {
      assert.equal(outcomes['chunked-oversize']?.ok, false);
      assert.match(outcomes['chunked-oversize'].message ?? '', /exceeded the 1000-byte limit/);
    });

    it('refuses a real response whose Content-Length exceeds the cap before reading it', () => {
      assert.equal(outcomes['declared-oversize']?.ok, false);
      assert.match(
        outcomes['declared-oversize'].message ?? '',
        /declares 99999 bytes, above the 1000-byte limit/,
      );
    });

    it('times out a real server that never answers', () => {
      assert.equal(outcomes['never-answers']?.ok, false);
      assert.equal(outcomes['never-answers'].name, 'FetchError');
      assert.match(outcomes['never-answers'].message ?? '', /Timed out after 400ms/);
    });
  },
);
