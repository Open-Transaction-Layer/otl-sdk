import assert from 'node:assert/strict';
import https from 'node:https';
import { syncBuiltinESMExports } from 'node:module';
import { PassThrough } from 'node:stream';
import { afterEach, describe, it, mock } from 'node:test';
import { FetchError, fetchText } from '../src/index.ts';

// ---------------------------------------------------------------------------
// The response callback of the built-in transport only runs once the socket is
// connected to an address the private-address guard accepts, and the guard
// refuses every address a test can reach. So these tests replace `https.request`
// and hand the callback a response the way a counterparty's server would. The
// guard itself is exercised in http-transport.test.ts; nothing here weakens it.
// ---------------------------------------------------------------------------

interface FakeResponse {
  readonly statusCode?: number;
  readonly headers: Record<string, string | string[] | undefined>;
  readonly body?: string;
}

type ResponseCallback = (res: PassThrough) => void;

/** Replace `https.request` so the response callback receives `response`. */
function respondWith(response: FakeResponse): void {
  mock.method(https, 'request', ((_options: unknown, callback: ResponseCallback) => {
    const req = {
      on() {
        return req;
      },
      end() {
        const res = Object.assign(new PassThrough(), {
          ...(response.statusCode === undefined ? {} : { statusCode: response.statusCode }),
          headers: response.headers,
        });
        res.end(response.body ?? '');
        queueMicrotask(() => {
          callback(res);
        });
      },
    };
    return req;
  }) as never);
  syncBuiltinESMExports();
}

/** Replace `https.request` so the request itself fails. */
function failWith(error: Error): void {
  mock.method(https, 'request', (() => {
    const handlers: Record<string, (reason: Error) => void> = {};
    const req = {
      on(event: string, handler: (reason: Error) => void) {
        handlers[event] = handler;
        return req;
      },
      end() {
        queueMicrotask(() => handlers['error']?.(error));
      },
    };
    return req;
  }) as never);
  syncBuiltinESMExports();
}

const URL_UNDER_TEST = 'https://counterparty.example.com/.well-known/did.jsonl';

afterEach(() => {
  mock.restoreAll();
  syncBuiltinESMExports();
});

describe('built-in transport response handling', () => {
  it('returns the body of a 200 response', async () => {
    respondWith({ statusCode: 200, headers: { 'content-type': 'application/jsonl' }, body: '{"a":1}' });
    assert.equal(await fetchText(URL_UNDER_TEST), '{"a":1}');
  });

  it('copies repeated and absent headers without failing', async () => {
    // A repeated header arrives as an array and an absent one as undefined; the
    // 200 body must still come through.
    respondWith({
      statusCode: 200,
      headers: { 'set-cookie': ['a=1', 'b=2'], 'x-missing': undefined, 'content-length': '2' },
      body: 'ok',
    });
    assert.equal(await fetchText(URL_UNDER_TEST), 'ok');
  });

  it('maps an error status to a FetchError carrying that status', async () => {
    respondWith({ statusCode: 503, headers: {}, body: 'down' });
    await assert.rejects(
      () => fetchText(URL_UNDER_TEST),
      (error: unknown) => {
        assert.ok(error instanceof FetchError);
        assert.equal(error.status, 503);
        assert.match(error.message, /HTTP 503/);
        return true;
      },
    );
  });

  it('refuses to follow a redirect and names where it pointed', async () => {
    respondWith({ statusCode: 302, headers: { location: 'https://internal.example.com/' } });
    await assert.rejects(
      () => fetchText(URL_UNDER_TEST),
      (error: unknown) => {
        assert.ok(error instanceof FetchError);
        assert.equal(error.status, 302);
        assert.equal(
          error.message,
          `Refusing to follow a redirect from "${URL_UNDER_TEST}" to "https://internal.example.com/"`,
        );
        return true;
      },
    );
  });

  for (const status of [204, 205, 304]) {
    it(`treats ${status} as having no body`, async () => {
      respondWith({ statusCode: status, headers: {}, body: 'must be ignored' });
      // 204 and 205 are not "ok" redirects, so they succeed with an empty body;
      // 304 is a redirect-class status and is refused as one.
      if (status === 304) {
        await assert.rejects(() => fetchText(URL_UNDER_TEST), FetchError);
      } else {
        assert.equal(await fetchText(URL_UNDER_TEST), '');
      }
    });
  }

  for (const status of [0, 99, 600, 999]) {
    it(`rejects the unusable status ${status}`, async () => {
      respondWith({ statusCode: status, headers: {} });
      await assert.rejects(
        () => fetchText(URL_UNDER_TEST),
        (error: unknown) => {
          assert.ok(error instanceof FetchError);
          assert.match(error.message, new RegExp(`unusable status ${status}`));
          return true;
        },
      );
    });
  }

  it('rejects a response with no status code at all', async () => {
    respondWith({ headers: {} });
    await assert.rejects(
      () => fetchText(URL_UNDER_TEST),
      (error: unknown) => {
        assert.ok(error instanceof FetchError);
        assert.match(error.message, /unusable status 0/);
        return true;
      },
    );
  });

  it('turns a header the runtime cannot represent into a rejection, not an uncaught exception', async () => {
    // A counterparty chooses its header names. One that Headers refuses to
    // hold throws inside an event callback, which would otherwise be uncaught.
    respondWith({ statusCode: 200, headers: { 'bad header name': 'x' }, body: 'x' });
    await assert.rejects(() => fetchText(URL_UNDER_TEST), FetchError);
  });

  it('reports a failed request as a FetchError that keeps the cause', async () => {
    const cause = new Error('socket hang up');
    failWith(cause);
    await assert.rejects(
      () => fetchText(URL_UNDER_TEST),
      (error: unknown) => {
        assert.ok(error instanceof FetchError);
        assert.match(error.message, /Could not fetch.*socket hang up/);
        assert.equal(error.cause, cause);
        return true;
      },
    );
  });
});
