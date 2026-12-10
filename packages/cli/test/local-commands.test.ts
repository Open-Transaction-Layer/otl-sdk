import assert from 'node:assert/strict';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { parseDidLog, type DidLogEntry } from '@open-transaction-layer/core';
import { TrustPerimeter } from '@open-transaction-layer/credentials';
import { toPublicKeyMultibase } from '@open-transaction-layer/keys';
import { FileKeyProvider } from '@open-transaction-layer/keys-dev';
import { CliError, run, Store } from '../src/index.ts';
import type { StoreOptions } from '../src/store.ts';

// The in-process half of the CLI suite. cli.test.ts drives the real binary in a
// child process, which V8 coverage cannot see, so the flows here call run()
// directly and capture what it writes.

const PASSPHRASE = 'local-commands-live-passphrase';
const PREROTATION_PASSPHRASE = 'local-commands-prerotation-passphrase';

/** The example GLEIF Level 1 record, read from the repository rather than copied. */
const GLEIF_FILE = join(import.meta.dirname, '..', '..', '..', 'examples', 'gleif-record.json');
/** The LEI the example record describes. Its check digits are valid. */
const LEI = '00000000000000000098';
/** A second LEI with valid check digits, used to provoke a mismatch with the record. */
const OTHER_LEI = '00000000000000000195';
const SUBJECT = 'did:webvh:QmTestScidForHostedParticipant0001:vasp.example.com';

const HOUR_MS = 3_600_000;
const DAY_MS = 86_400_000;

interface GleifFixture {
  readonly data: { readonly attributes: { readonly registration: { readonly nextRenewalDate: string } } };
}
/** The renewal date the example record carries, which bounds any LEI credential's validUntil. */
const RENEWAL_DATE = (JSON.parse(readFileSync(GLEIF_FILE, 'utf8')) as GleifFixture).data.attributes
  .registration.nextRenewalDate;

const freshRoot = (): string => mkdtempSync(join(tmpdir(), 'otl-local-commands-'));
const shiftIso = (iso: string, ms: number): string => new Date(Date.parse(iso) + ms).toISOString();
const hoursAgo = (hours: number): string => new Date(Date.now() - hours * HOUR_MS).toISOString();

interface Captured {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

/**
 * Run the CLI in-process and capture everything it writes.
 *
 * Both passphrases are always passed, so the result never depends on the
 * environment. The stream replacements are undone even when run() throws.
 */
async function invoke(options: StoreOptions, argv: readonly string[]): Promise<Captured> {
  const stdout: string[] = [];
  const stderr: string[] = [];
  const realStdout = process.stdout.write.bind(process.stdout);
  const realStderr = process.stderr.write.bind(process.stderr);
  process.stdout.write = (chunk: string | Uint8Array): boolean => {
    stdout.push(Buffer.from(chunk).toString('utf8'));
    return true;
  };
  process.stderr.write = (chunk: string | Uint8Array): boolean => {
    stderr.push(Buffer.from(chunk).toString('utf8'));
    return true;
  };
  try {
    const code = await run(argv, options);
    return { code, stdout: stdout.join(''), stderr: stderr.join('') };
  } finally {
    process.stdout.write = realStdout;
    process.stderr.write = realStderr;
  }
}

function otl(root: string, ...argv: string[]): Promise<Captured> {
  return invoke({ root, passphrase: PASSPHRASE, preRotationPassphrase: PREROTATION_PASSPHRASE }, argv);
}

interface Created {
  readonly did: string;
  readonly scid: string;
  readonly exportDir: string;
}

async function createDid(root: string, domain = 'vasp.example.com', ...extra: string[]): Promise<Created> {
  const result = await otl(root, 'did', 'create', '--domain', domain, '--json', ...extra);
  assert.equal(result.code, 0, result.stderr);
  return JSON.parse(result.stdout) as Created;
}

/** A DID that already has a credential signing key and so can issue. */
async function issuer(root: string): Promise<Created> {
  const created = await createDid(root, 'lou.example.org');
  const added = await otl(root, 'credential', 'add-issuance-key');
  assert.equal(added.code, 0, added.stderr);
  return created;
}

interface VerificationMethod {
  readonly id: string;
  readonly type: string;
  readonly publicKeyJwk?: { readonly crv: string };
  readonly publicKeyMultibase?: string;
}

interface DidDocument {
  readonly id: string;
  readonly verificationMethod: readonly VerificationMethod[];
  readonly assertionMethod?: readonly string[];
  readonly authentication?: readonly string[];
  readonly keyAgreement?: readonly string[];
  readonly service?: readonly { readonly id: string; readonly type: string }[];
}

async function showDocument(root: string, ...extra: string[]): Promise<DidDocument> {
  const result = await otl(root, 'did', 'show', ...extra);
  assert.equal(result.code, 0, result.stderr);
  return JSON.parse(result.stdout) as DidDocument;
}

const didDirOf = (root: string, scid: string): string => join(root, 'dids', scid);
const logPathOf = (root: string, scid: string): string => join(didDirOf(root, scid), 'log.jsonl');

function readEntries(root: string, scid: string): DidLogEntry[] {
  return parseDidLog(readFileSync(logPathOf(root, scid), 'utf8'));
}

interface IssuedRecord {
  readonly index: number;
  readonly listId: string;
  readonly subject: string;
}

/** The private index of issued credentials, which never leaves the DID directory. */
function issuedRecords(root: string, scid: string): Record<string, IssuedRecord> {
  return JSON.parse(readFileSync(join(didDirOf(root, scid), 'issued.json'), 'utf8')) as Record<
    string,
    IssuedRecord
  >;
}

interface IssuedCredential {
  readonly id: string;
  readonly type: readonly string[];
  readonly validUntil?: string;
  readonly credentialSubject: {
    readonly id: string;
    readonly lei?: string;
    readonly commonName?: string;
    readonly watchers?: readonly string[];
  };
  readonly credentialStatus?: readonly { readonly id: string; readonly statusListIndex: string }[];
}

interface StatusListCredential {
  readonly id: string;
  readonly type: readonly string[];
  readonly validUntil?: string;
  readonly credentialSubject: { readonly id: string; readonly encodedList: string };
}

const statusListFile = (exportDir: string, listId: string): string =>
  join(exportDir, '.well-known', 'status-lists', listId);

/** Rewrite a published status list in place, for the cases that need an expired or incomplete list. */
function editStatusList(
  exportDir: string,
  listId: string,
  edit: (list: Record<string, unknown>) => void,
): void {
  const path = statusListFile(exportDir, listId);
  const list = JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>;
  edit(list);
  writeFileSync(path, JSON.stringify(list));
}

const issueLei = (root: string, ...extra: string[]): Promise<Captured> =>
  otl(root, 'credential', 'issue', '--lei', LEI, '--subject', SUBJECT, '--gleif-file', GLEIF_FILE, ...extra);

const issueHosting = (root: string, ...extra: string[]): Promise<Captured> =>
  otl(root, 'credential', 'issue-hosting', '--subject', SUBJECT, '--common-name', 'Example VASP', ...extra);

describe('CLI in-process - dispatch and output routing', () => {
  it('prints usage when run with no arguments', async () => {
    const result = await otl(freshRoot());
    assert.equal(result.code, 0);
    assert.match(result.stdout, /OTL Identity layer tool/);
  });

  it('prints usage for `help` and for --help on a subcommand without running it', async () => {
    const root = freshRoot();
    const helped = await otl(root, 'help');
    assert.equal(helped.code, 0);
    assert.match(helped.stdout, /OTL Identity layer tool/);

    const subcommandHelp = await otl(root, 'did', 'create', '--help');
    assert.equal(subcommandHelp.code, 0);
    assert.match(subcommandHelp.stdout, /OTL Identity layer tool/);
    assert.equal(existsSync(join(root, 'dids')), false, '--help must not create a DID');
  });

  it('reports an unknown command on stderr and exits 1', async () => {
    const result = await otl(freshRoot(), 'nonsense', 'thing');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /Unknown command "nonsense thing"/);
    assert.equal(result.stdout, '');
  });

  it('prints the NON-PRODUCTION banner for commands that touch the keystore', async () => {
    const result = await otl(freshRoot(), 'did', 'list');
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stderr, /^NON-PRODUCTION: keys are held in files/m);
  });

  it('skips the banner for read-only commands, including ones that fail', async () => {
    const root = freshRoot();
    const trust = await otl(root, 'trust', 'list');
    assert.equal(trust.code, 0);
    assert.doesNotMatch(trust.stderr, /NON-PRODUCTION/);

    // A positional argument after the command must not change which branch is taken.
    const encrypt = await otl(root, 'encrypt');
    assert.equal(encrypt.code, 1);
    assert.doesNotMatch(encrypt.stderr, /NON-PRODUCTION/);
    assert.match(encrypt.stderr, /Missing required option --did/);

    const encryptWithArg = await otl(root, 'encrypt', 'extra');
    assert.equal(encryptWithArg.code, 1);
    assert.doesNotMatch(encryptWithArg.stderr, /NON-PRODUCTION/);
  });

  it('prints a CliError as an error line followed by its hint', async () => {
    const result = await otl(freshRoot(), 'did', 'create');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /^error: Missing required option --domain$/m);
    assert.match(result.stderr, /^ {2}For example: --domain vasp\.example\.com$/m);
  });

  it('omits the hint line when a CliError carries none', async () => {
    const root = freshRoot();
    await createDid(root);
    const result = await otl(root, 'did', 'show', '--version', '99');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /^error: DID .* has no version 99$/m);
    assert.doesNotMatch(result.stderr, /^ {2}\S/m, 'no hint line should follow');
  });

  it('maps an expected protocol error to exit 1 as a one-line instruction', async () => {
    const root = freshRoot();
    await issuer(root);
    const result = await otl(
      root,
      'credential',
      'issue',
      '--lei',
      OTHER_LEI,
      '--subject',
      SUBJECT,
      '--gleif-file',
      GLEIF_FILE,
    );
    assert.equal(result.code, 1);
    assert.match(
      result.stderr,
      /^error: GLEIF returned LEI "00000000000000000098" but "00000000000000000195" was requested$/m,
    );
    assert.doesNotMatch(result.stderr, /^[ \t]+at /m, 'an expected error must not print a stack trace');
  });

  it('maps a credential validation failure to exit 1 as an instruction', async () => {
    const root = freshRoot();
    const created = await issuer(root);
    const result = await issueLei(root, '--subject', created.did);
    assert.equal(result.code, 1);
    assert.match(result.stderr, /may not be self-issued/);
    assert.doesNotMatch(result.stderr, /^[ \t]+at /m);
  });

  it('lets an unexpected error propagate rather than printing it as an instruction', async () => {
    // A root that is a regular file cannot hold a store, so the failure is an
    // environmental fault rather than an expected operating condition.
    const root = freshRoot();
    const notADirectory = join(root, 'a-file');
    writeFileSync(notADirectory, 'not a directory');
    await assert.rejects(
      invoke({ root: notADirectory, passphrase: PASSPHRASE, preRotationPassphrase: PREROTATION_PASSPHRASE }, [
        'did',
        'list',
      ]),
      (error: unknown) => error instanceof Error && !(error instanceof CliError),
    );
  });
});

describe('CLI in-process - did create', () => {
  it('creates the authentication key on P-256 when asked, accepting the secp256r1 alias', async () => {
    for (const curve of ['p256', 'secp256r1']) {
      const root = freshRoot();
      await createDid(root, 'vasp.example.com', '--curve', curve);
      const doc = await showDocument(root);
      assert.equal(doc.verificationMethod[0]?.publicKeyJwk?.crv, 'P-256', curve);
    }
  });

  it('accepts Ed25519 spelled out in any letter case as the authentication key curve', async () => {
    const root = freshRoot();
    await createDid(root, 'vasp.example.com', '--curve', 'Ed25519');
    const doc = await showDocument(root);
    assert.equal(doc.verificationMethod[0]?.type, 'Ed25519VerificationKey2020');
  });

  it('refuses X25519 and unknown curves before writing anything', async () => {
    const root = freshRoot();
    const x25519 = await otl(root, 'did', 'create', '--domain', 'x.example.com', '--curve', 'x25519');
    assert.equal(x25519.code, 1);
    assert.match(x25519.stderr, /X25519 is a key-agreement curve and cannot sign/);

    const unknown = await otl(root, 'did', 'create', '--domain', 'x.example.com', '--curve', 'rsa');
    assert.equal(unknown.code, 1);
    assert.match(unknown.stderr, /Unknown curve "rsa"/);
    assert.equal(existsSync(join(root, 'dids')), false, 'a refused curve must leave no state');
  });

  it('creates no authentication key with --no-authentication-key and still produces a valid log', async () => {
    const root = freshRoot();
    const created = await createDid(root, 'vasp.example.com', '--no-authentication-key');
    const doc = await showDocument(root);
    assert.deepEqual(doc.verificationMethod, []);
    assert.equal(
      readdirSync(join(didDirOf(root, created.scid), 'keys')).includes('authentication-key.json'),
      false,
    );

    const validated = await otl(root, 'did', 'validate', '--json');
    assert.equal(validated.code, 0, validated.stderr);
    assert.equal((JSON.parse(validated.stdout) as { valid: boolean }).valid, true);
  });

  it('records the --time it is given as the creation time', async () => {
    const root = freshRoot();
    const when = hoursAgo(2);
    await createDid(root, 'vasp.example.com', '--time', when);
    const listed = JSON.parse((await otl(root, 'did', 'list', '--json')).stdout) as { createdAt: string }[];
    assert.equal(listed[0]?.createdAt, when);
  });

  it('tells the operator where to publish the tree in human mode', async () => {
    const result = await otl(freshRoot(), 'did', 'create', '--domain', 'vasp.example.com');
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stdout, /^Created did:webvh:\S+:vasp\.example\.com$/m);
    assert.match(result.stdout, /^ {2}SCID {4}Qm\S+$/m);
    assert.match(
      result.stdout,
      /^ {2}Publish .*\/\.well-known\/ at https:\/\/vasp\.example\.com\/\.well-known\/$/m,
    );
  });

  it('warns when the pre-rotation passphrase is the same as the live one', async () => {
    const result = await invoke(
      { root: freshRoot(), passphrase: PASSPHRASE, preRotationPassphrase: PASSPHRASE },
      ['did', 'create', '--domain', 'vasp.example.com', '--json'],
    );
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stderr, /OTL_PREROTATION_PASSPHRASE is unset/);
  });

  it('does not warn when the pre-rotation passphrase is separate', async () => {
    const result = await otl(freshRoot(), 'did', 'create', '--domain', 'vasp.example.com', '--json');
    assert.equal(result.code, 0, result.stderr);
    assert.doesNotMatch(result.stderr, /OTL_PREROTATION_PASSPHRASE is unset/);
  });

  it('refuses to create without a keystore passphrase and leaves no state behind', async () => {
    const root = freshRoot();
    const result = await invoke({ root, passphrase: '', preRotationPassphrase: PREROTATION_PASSPHRASE }, [
      'did',
      'create',
      '--domain',
      'vasp.example.com',
    ]);
    assert.equal(result.code, 1);
    assert.match(result.stderr, /No keystore passphrase configured/);
    assert.match(result.stderr, /OTL_KEYSTORE_PASSPHRASE/);
    assert.equal(existsSync(join(root, 'dids')), false);
    assert.equal(existsSync(join(root, 'config.json')), false);
  });

  it('refuses an empty pre-rotation passphrase and leaves no state behind', async () => {
    const root = freshRoot();
    const result = await invoke({ root, passphrase: PASSPHRASE, preRotationPassphrase: '' }, [
      'did',
      'create',
      '--domain',
      'vasp.example.com',
    ]);
    assert.equal(result.code, 1);
    assert.match(result.stderr, /FileKeyProvider requires a passphrase/);
    assert.equal(existsSync(join(root, 'config.json')), false);
  });
});

describe('CLI in-process - did list and show', () => {
  it('reports that nothing exists before any DID is created', async () => {
    const root = freshRoot();
    const human = await otl(root, 'did', 'list');
    assert.equal(human.code, 0);
    assert.match(human.stdout, /^No local DIDs\. Create one with: otl did create --domain <domain>$/m);

    const json = await otl(root, 'did', 'list', '--json');
    assert.equal(json.stdout.trim(), '[]');
  });

  it('marks only the active DID in the human listing', async () => {
    const root = freshRoot();
    const first = await createDid(root, 'first.example.org');
    const second = await createDid(root, 'second.example.org');
    const lines = (await otl(root, 'did', 'list')).stdout.split('\n');
    assert.ok(lines.includes(`  ${first.did}`), 'the inactive DID is indented');
    assert.ok(lines.includes(`* ${second.did}`), 'the active DID is starred');
  });

  it('reports the active flag in the JSON listing', async () => {
    const root = freshRoot();
    await createDid(root, 'first.example.org');
    const second = await createDid(root, 'second.example.org');
    const listed = JSON.parse((await otl(root, 'did', 'list', '--json')).stdout) as {
      did: string;
      active: boolean;
    }[];
    assert.equal(listed.length, 2);
    assert.equal(listed.find((d) => d.did === second.did)?.active, true);
    assert.equal(listed.filter((d) => d.active).length, 1);
  });

  it('shows the latest document by default, and an earlier one by version number', async () => {
    const root = freshRoot();
    const created = await createDid(root);
    const service = JSON.stringify({
      id: '#whois',
      type: 'OtlWhois',
      serviceEndpoint: 'https://vasp.example.com/.well-known/whois.vp',
    });
    assert.equal((await otl(root, 'did', 'add-service', '--service', service)).code, 0);

    const latest = await showDocument(root);
    assert.equal(latest.id, created.did);
    assert.equal(
      latest.service?.some((s) => s.id.endsWith('#whois')),
      true,
    );

    const genesis = await showDocument(root, '--version', '1');
    assert.equal(genesis.service, undefined, 'version 1 predates the service');
  });

  it('refuses a version that does not exist, including a non-numeric one', async () => {
    const root = freshRoot();
    await createDid(root);
    const missing = await otl(root, 'did', 'show', '--version', '99');
    assert.equal(missing.code, 1);
    assert.match(missing.stderr, /has no version 99/);

    const nonNumeric = await otl(root, 'did', 'show', '--version', 'abc');
    assert.equal(nonNumeric.code, 1);
    assert.match(nonNumeric.stderr, /has no version abc/);
  });

  it('selects the only DID when no active DID is recorded', async () => {
    const root = freshRoot();
    const created = await createDid(root);
    rmSync(join(root, 'config.json'));
    const doc = await showDocument(root);
    assert.equal(doc.id, created.did);
  });

  it('refuses to guess between several DIDs when none is active', async () => {
    const root = freshRoot();
    await createDid(root, 'first.example.org');
    await createDid(root, 'second.example.org');
    rmSync(join(root, 'config.json'));
    const result = await otl(root, 'did', 'show');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /^error: No DID selected$/m);
    assert.match(result.stderr, /^ {2}Pass --did <did>$/m);
  });

  it('tells the operator how to create a first DID when there are none', async () => {
    const result = await otl(freshRoot(), 'did', 'show');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /^error: No DID selected$/m);
    assert.match(result.stderr, /^ {2}Create one with: otl did create --domain <domain>$/m);
  });

  it('selects a DID by its SCID', async () => {
    const root = freshRoot();
    const first = await createDid(root, 'first.example.org');
    await createDid(root, 'second.example.org');
    const doc = await showDocument(root, '--did', first.scid);
    assert.equal(doc.id, first.did);
  });

  it('reports an explicit --did that matches no local DID', async () => {
    const root = freshRoot();
    await createDid(root);
    const result = await otl(root, 'did', 'show', '--did', 'did:webvh:QmNobody:nowhere.example');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /No local DID matching "did:webvh:QmNobody:nowhere\.example"/);
  });

  it('reports an active DID that is no longer on disk', async () => {
    const root = freshRoot();
    await createDid(root);
    writeFileSync(join(root, 'config.json'), JSON.stringify({ activeDid: 'did:webvh:QmGone:gone.example' }));
    const result = await otl(root, 'did', 'show');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /No local DID matching "did:webvh:QmGone:gone\.example"/);
  });
});

describe('CLI in-process - did add-key', () => {
  it('requires a label', async () => {
    const root = freshRoot();
    await createDid(root);
    const result = await otl(root, 'did', 'add-key');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /Missing required option --label/);
    assert.match(result.stderr, /agreement-key/);
  });

  it('refuses an unknown curve', async () => {
    const root = freshRoot();
    await createDid(root);
    const result = await otl(root, 'did', 'add-key', '--label', 'k1', '--curve', 'rsa');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /Unknown curve "rsa"/);
  });

  it('refuses a label that starts with #', async () => {
    const root = freshRoot();
    await createDid(root);
    const result = await otl(root, 'did', 'add-key', '--label', '#k2');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /Invalid key label "#k2"/);
  });

  it('places an X25519 key under keyAgreement by default', async () => {
    const root = freshRoot();
    const created = await createDid(root);
    const added = await otl(root, 'did', 'add-key', '--label', 'agreement', '--curve', 'x25519');
    assert.equal(added.code, 0, added.stderr);

    const doc = await showDocument(root);
    assert.equal(doc.keyAgreement?.includes(`${created.did}#agreement`), true);
    assert.equal((doc.assertionMethod ?? []).includes(`${created.did}#agreement`), false);
  });

  it('uses one key for credentials, status lists and presentations when both purposes are declared', async () => {
    const root = freshRoot();
    const created = await createDid(root);
    const added = await otl(
      root,
      'did',
      'add-key',
      '--label',
      'multi',
      '--purpose',
      'authentication,assertionMethod',
    );
    assert.equal(added.code, 0, added.stderr);
    const keyId = `${created.did}#multi`;
    const document = await showDocument(root);
    assert.ok(document.authentication?.includes(keyId));
    assert.deepEqual(document.assertionMethod, [keyId]);

    type Signed = { proof: { verificationMethod: string; proofPurpose: string } };
    const issued = await issueHosting(root, '--json');
    assert.equal(issued.code, 0, issued.stderr);
    const { credential, statusList } = JSON.parse(issued.stdout) as {
      credential: Signed;
      statusList: Signed;
    };
    for (const { proof } of [credential, statusList]) {
      assert.equal(proof.verificationMethod, keyId);
      assert.equal(proof.proofPurpose, 'assertionMethod');
    }

    const published = await otl(root, 'whois', 'publish', '--vp-key', 'multi', '--allow-empty', '--json');
    assert.equal(published.code, 0, published.stderr);
    const { path } = JSON.parse(published.stdout) as { path: string };
    const { proof } = JSON.parse(readFileSync(path, 'utf8')) as Signed;
    assert.equal(proof.verificationMethod, keyId);
    assert.equal(proof.proofPurpose, 'authentication');
  });

  it('refuses an X25519 key for assertionMethod', async () => {
    const root = freshRoot();
    await createDid(root);
    const result = await otl(
      root,
      'did',
      'add-key',
      '--label',
      'k4',
      '--curve',
      'x25519',
      '--purpose',
      'assertionMethod',
    );
    assert.equal(result.code, 1);
    assert.match(result.stderr, /uses X25519, which cannot be used for assertionMethod/);
  });

  it('refuses a fragment the document already has', async () => {
    const root = freshRoot();
    await createDid(root);
    assert.equal((await otl(root, 'did', 'add-key', '--label', 'k1')).code, 0);
    const again = await otl(root, 'did', 'add-key', '--label', 'k1');
    assert.equal(again.code, 1);
    assert.match(again.stderr, /already has a verification method #k1/);
  });

  it('reuses a key left behind by an earlier failed run on the same curve', async () => {
    const root = freshRoot();
    const created = await createDid(root);
    const leftover = await new FileKeyProvider({
      directory: join(didDirOf(root, created.scid), 'keys'),
      passphrase: PASSPHRASE,
    }).generateKey('agreement', 'X25519');

    const added = await otl(root, 'did', 'add-key', '--label', 'agreement', '--curve', 'x25519');
    assert.equal(added.code, 0, added.stderr);

    const doc = await showDocument(root);
    const key = doc.verificationMethod.find((m) => m.id.endsWith('#agreement'));
    assert.equal(key?.publicKeyMultibase, toPublicKeyMultibase(leftover.publicKey));
  });

  it('refuses a leftover key that is on a different curve', async () => {
    const root = freshRoot();
    const created = await createDid(root);
    await new FileKeyProvider({
      directory: join(didDirOf(root, created.scid), 'keys'),
      passphrase: PASSPHRASE,
    }).generateKey('agreement', 'Ed25519');

    const result = await otl(root, 'did', 'add-key', '--label', 'agreement', '--curve', 'x25519');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /Key "agreement" already exists on curve Ed25519, not X25519/);
  });

  it('confirms the new version in human mode', async () => {
    const root = freshRoot();
    await createDid(root);
    const result = await otl(root, 'did', 'add-key', '--label', 'k1');
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stdout, /^Added #k1 — now at version 2-Qm\S+$/m);
  });

  it(
    'rejects an unknown --purpose instead of silently dropping it',
    {
      todo: 'An unknown purpose is dropped without an error, so the key is added to no relationship at all.',
    },
    async () => {
      const root = freshRoot();
      await createDid(root);
      const result = await otl(root, 'did', 'add-key', '--label', 'k1', '--purpose', 'bogus');
      assert.equal(result.code, 1, result.stdout);
      assert.match(result.stderr, /purpose/i);
    },
  );
});

describe('CLI in-process - did add-service', () => {
  it('requires either --file or --service', async () => {
    const root = freshRoot();
    await createDid(root);
    const result = await otl(root, 'did', 'add-service');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /Provide the service entry with --file <path> or --service <json>/);
  });

  it('adds an inline service and confirms the new version in human mode', async () => {
    const root = freshRoot();
    await createDid(root);
    const service = JSON.stringify({
      id: '#whois',
      type: 'OtlWhois',
      serviceEndpoint: 'https://vasp.example.com/.well-known/whois.vp',
    });
    const result = await otl(root, 'did', 'add-service', '--service', service);
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stdout, /^Added service #whois — now at version 2-Qm\S+$/m);
    assert.match(result.stderr, /Rotated the DID Management Key/);
  });

  it('adds a service from a file and returns the new document in JSON mode', async () => {
    const root = freshRoot();
    await createDid(root);
    const file = join(root, 'service.json');
    writeFileSync(
      file,
      JSON.stringify({
        id: '#files',
        type: 'OtlWhois',
        serviceEndpoint: 'https://vasp.example.com/.well-known/files.vp',
      }),
    );
    const result = await otl(root, 'did', 'add-service', '--file', file, '--json');
    assert.equal(result.code, 0, result.stderr);
    const state = JSON.parse(result.stdout) as { service?: { id: string }[] };
    assert.equal(
      state.service?.some((s) => s.id.endsWith('#files')),
      true,
    );
  });

  it('refuses inline text that is not JSON', async () => {
    const root = freshRoot();
    await createDid(root);
    const result = await otl(root, 'did', 'add-service', '--service', '{not json');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /Service entry is not valid JSON/);
  });

  it('refuses a non-HTTPS endpoint and says why', async () => {
    const root = freshRoot();
    await createDid(root);
    const service = JSON.stringify({ id: '#x', type: 'X', serviceEndpoint: 'http://insecure.example' });
    const result = await otl(root, 'did', 'add-service', '--service', service);
    assert.equal(result.code, 1);
    assert.match(result.stderr, /must use https/);
  });

  it(
    'names the file when --file cannot be read',
    { todo: 'A missing file is reported as invalid JSON, so the operator is not told which path failed.' },
    async () => {
      const root = freshRoot();
      await createDid(root);
      const missing = join(root, 'no-such-service.json');
      const result = await otl(root, 'did', 'add-service', '--file', missing);
      assert.equal(result.code, 1);
      assert.ok(result.stderr.includes(missing), result.stderr);
    },
  );
});

describe('CLI in-process - did rotate and deactivate', () => {
  it('rotates the management key without changing the document, in JSON mode', async () => {
    const root = freshRoot();
    const created = await createDid(root);
    const before = await showDocument(root);

    const result = await otl(root, 'did', 'rotate', '--json');
    assert.equal(result.code, 0, result.stderr);
    const body = JSON.parse(result.stdout) as { rotated: boolean; versionId: string; updateKeys: unknown[] };
    assert.equal(body.rotated, true);
    assert.match(body.versionId, /^2-Qm/);
    assert.equal(body.updateKeys.length, 1);

    assert.deepEqual(await showDocument(root), before, 'a rotation must not change the document');
    assert.equal(readEntries(root, created.scid).length, 2);
  });

  it('confirms the rotation in human mode', async () => {
    const root = freshRoot();
    await createDid(root);
    const result = await otl(root, 'did', 'rotate');
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stdout, /^Rotated the DID Management Key — now at version 2-Qm\S+$/m);
  });

  it('refuses to deactivate without --yes and changes nothing', async () => {
    const root = freshRoot();
    const created = await createDid(root);
    const result = await otl(root, 'did', 'deactivate');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /is permanent/);
    assert.match(result.stderr, /Re-run with --yes to confirm/);
    assert.equal(readEntries(root, created.scid).length, 1);
  });

  it('deactivates with --yes and confirms it in human mode', async () => {
    const root = freshRoot();
    const created = await createDid(root);
    const result = await otl(root, 'did', 'deactivate', '--yes');
    assert.equal(result.code, 0, result.stderr);
    assert.ok(result.stdout.split('\n').includes(`Deactivated ${created.did}`), result.stdout);
    assert.equal(readEntries(root, created.scid).length, 2);
  });
});

describe('CLI in-process - did validate', () => {
  it('reports a valid log in both output modes', async () => {
    const root = freshRoot();
    await createDid(root);

    const human = await otl(root, 'did', 'validate');
    assert.equal(human.code, 0, human.stderr);
    assert.match(human.stdout, /is valid across 1 version\(s\)/);

    const json = await otl(root, 'did', 'validate', '--json');
    assert.deepEqual(JSON.parse(json.stdout), { valid: true, issues: [], versionCount: 1 });
  });

  it('reports a tampered log with its entry number and exits 2', async () => {
    const root = freshRoot();
    const created = await createDid(root);
    const path = logPathOf(root, created.scid);
    const text = readFileSync(path, 'utf8');
    writeFileSync(path, text.replace('vasp.example.com', 'evil.example.com'));

    const human = await otl(root, 'did', 'validate');
    assert.equal(human.code, 2);
    assert.match(human.stdout, /FAILED validation:/);
    assert.match(human.stdout, /^ {2}- \[entry 1\] /m);
    assert.match(human.stderr, /^error: Local DID log failed validation$/m);

    const json = await otl(root, 'did', 'validate', '--json');
    assert.equal(json.code, 2);
    const body = JSON.parse(json.stdout) as { valid: boolean; issues: { entry?: number }[] };
    assert.equal(body.valid, false);
    assert.equal(
      body.issues.some((i) => i.entry === 1),
      true,
    );
  });

  it('reports an empty log with no entry number and exits 2', async () => {
    const root = freshRoot();
    const created = await createDid(root);
    writeFileSync(logPathOf(root, created.scid), '');

    const human = await otl(root, 'did', 'validate');
    assert.equal(human.code, 2);
    assert.match(human.stdout, /^ {2}- DID log is empty$/m);
    assert.doesNotMatch(human.stdout, /\[entry/);
  });
});

describe('CLI in-process - store state that is missing or damaged', () => {
  it('reports a missing log with its path', async () => {
    const root = freshRoot();
    const created = await createDid(root);
    rmSync(logPathOf(root, created.scid));

    const shown = await otl(root, 'did', 'show');
    assert.equal(shown.code, 1);
    assert.match(shown.stderr, /^error: No DID log at .*log\.jsonl$/m);

    const validated = await otl(root, 'did', 'validate');
    assert.equal(validated.code, 1);
    assert.match(validated.stderr, /No DID log at/);
  });

  it('refuses to append to an empty log, from both rotate and add-key', async () => {
    const root = freshRoot();
    const created = await createDid(root);
    writeFileSync(logPathOf(root, created.scid), '');

    const rotated = await otl(root, 'did', 'rotate');
    assert.equal(rotated.code, 1);
    assert.match(rotated.stderr, /^error: The DID log is empty$/m);
    assert.match(rotated.stderr, /Nothing can be appended to a log with no entries/);

    const added = await otl(root, 'did', 'add-key', '--label', 'k1');
    assert.equal(added.code, 1);
    assert.match(added.stderr, /The DID log is empty/);
  });

  it('refuses to extend a DID whose committed key is missing, and leaves the log alone', async () => {
    const root = freshRoot();
    const created = await createDid(root);
    rmSync(join(didDirOf(root, created.scid), 'prerotation', 'did-management-1.json'));

    const result = await otl(root, 'did', 'rotate');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /Committed key "did-management-1" is missing from the pre-rotation store/);
    assert.match(result.stderr, /effectively frozen/);
    assert.equal(readEntries(root, created.scid).length, 1);
  });

  it('reads without the keystore passphrase but refuses to write with it', async () => {
    const root = freshRoot();
    const created = await createDid(root);
    const noPassphrase = { root, passphrase: '', preRotationPassphrase: PREROTATION_PASSPHRASE };

    const shown = await invoke(noPassphrase, ['did', 'show']);
    assert.equal(shown.code, 0, shown.stderr);
    const listed = await invoke(noPassphrase, ['did', 'list']);
    assert.equal(listed.code, 0, listed.stderr);

    const rotated = await invoke(noPassphrase, ['did', 'rotate']);
    assert.equal(rotated.code, 1);
    assert.match(rotated.stderr, /No keystore passphrase configured/);
    assert.equal(readEntries(root, created.scid).length, 1);
  });

  it('does not silently guess an active DID from a damaged config file', async () => {
    const root = freshRoot();
    await createDid(root);
    writeFileSync(join(root, 'config.json'), '{ not json');
    await assert.rejects(otl(root, 'did', 'list'), SyntaxError);
  });
});

describe('CLI in-process - credential signing key', () => {
  it('adds the default issuance key, records it, and confirms in human mode', async () => {
    const root = freshRoot();
    const created = await createDid(root);
    const result = await otl(root, 'credential', 'add-issuance-key');
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stdout, /^Added #credential-issuance-key — now at version 2-Qm\S+$/m);

    const doc = await showDocument(root);
    assert.equal(doc.assertionMethod?.includes(`${created.did}#credential-issuance-key`), true);
    const meta = JSON.parse(readFileSync(join(didDirOf(root, created.scid), 'meta.json'), 'utf8')) as {
      issuanceKeyFragment?: string;
    };
    assert.equal(meta.issuanceKeyFragment, 'credential-issuance-key');
  });

  it('lets the issuer choose the fragment and refuses a second key with the same one', async () => {
    const root = freshRoot();
    await createDid(root);
    const first = await otl(root, 'credential', 'add-issuance-key', '--label', 'my-key', '--json');
    assert.equal(first.code, 0, first.stderr);

    const duplicate = await otl(root, 'credential', 'add-issuance-key', '--label', 'my-key');
    assert.equal(duplicate.code, 1);
    assert.match(duplicate.stderr, /already has a #my-key/);
  });

  it('refuses a label that is already a verification method added by did add-key', async () => {
    const root = freshRoot();
    await createDid(root);
    assert.equal((await otl(root, 'did', 'add-key', '--label', 'taken')).code, 0);

    const result = await otl(root, 'credential', 'add-issuance-key', '--label', 'taken');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /already has a verification method #taken/);
  });

  it('refuses to issue, issue-hosting, revoke or refresh without an issuance key', async () => {
    const root = freshRoot();
    const created = await createDid(root);
    const issued = await issueLei(root);
    assert.equal(issued.code, 1);
    assert.match(issued.stderr, /has no key under assertionMethod that this store holds/);
    assert.match(issued.stderr, /Add one first: otl credential add-issuance-key/);

    const hosted = await issueHosting(root);
    assert.equal(hosted.code, 1);
    assert.match(hosted.stderr, /has no key under assertionMethod that this store holds/);

    const revoked = await otl(root, 'credential', 'revoke', '--credential', 'urn:uuid:x');
    assert.equal(revoked.code, 1);
    assert.match(revoked.stderr, /has no key under assertionMethod that this store holds/);

    const refreshed = await otl(root, 'credential', 'refresh-status');
    assert.equal(refreshed.code, 1);
    assert.ok(
      refreshed.stderr.includes(`${created.did} has no key under assertionMethod that this store holds`),
      refreshed.stderr,
    );
  });
});

describe('CLI in-process - LEI credentials', () => {
  it('issues an OtlLeiCredential that expires with the registration, in JSON mode', async () => {
    const root = freshRoot();
    await issuer(root);
    const result = await issueLei(root, '--json');
    assert.equal(result.code, 0, result.stderr);

    const body = JSON.parse(result.stdout) as {
      credential: IssuedCredential;
      statusList: StatusListCredential;
    };
    assert.deepEqual(body.credential.type, ['VerifiableCredential', 'OtlLeiCredential']);
    assert.equal(body.credential.credentialSubject.lei, LEI);
    assert.equal(body.credential.credentialSubject.id, SUBJECT);
    assert.equal(
      body.credential.validUntil,
      RENEWAL_DATE,
      'validUntil defaults to nextRenewalDate (spec 4.8)',
    );
    assert.equal(body.credential.credentialStatus?.length, 1);
    assert.deepEqual(body.statusList.type, ['VerifiableCredential', 'BitstringStatusListCredential']);
  });

  it('prints a summary line and then the credential in human mode', async () => {
    const root = freshRoot();
    await issuer(root);
    const result = await issueLei(root);
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stdout, /^Issued urn:uuid:\S+ to did:webvh:\S+$/m);
    assert.match(result.stdout, /"OtlLeiCredential"/);
  });

  it('honours an earlier --valid-until', async () => {
    const root = freshRoot();
    await issuer(root);
    const earlier = shiftIso(RENEWAL_DATE, -DAY_MS);
    const result = await issueLei(root, '--valid-until', earlier, '--json');
    assert.equal(result.code, 0, result.stderr);
    const body = JSON.parse(result.stdout) as { credential: IssuedCredential };
    assert.equal(body.credential.validUntil, earlier);
  });

  it('refuses a --valid-until later than the registration renewal date', async () => {
    const root = freshRoot();
    await issuer(root);
    const later = shiftIso(RENEWAL_DATE, 365 * DAY_MS);
    const result = await issueLei(root, '--valid-until', later);
    assert.equal(result.code, 1);
    assert.match(result.stderr, /must not be later than registration\.nextRenewalDate/);
  });

  it('refuses a LEI with bad check digits before any lookup, including an empty --gleif-file', async () => {
    const root = freshRoot();
    await issuer(root);
    // An empty --gleif-file is ignored, so the lookup would go to GLEIF. The
    // local check on the LEI must refuse first, which keeps this test offline.
    const result = await otl(
      root,
      'credential',
      'issue',
      '--lei',
      'BADLEI',
      '--subject',
      SUBJECT,
      '--gleif-file',
      '',
    );
    assert.equal(result.code, 1);
    assert.match(result.stderr, /Refusing to look up an invalid LEI/);
  });

  it('refuses a GLEIF record that describes a different LEI', async () => {
    const root = freshRoot();
    await issuer(root);
    const result = await otl(
      root,
      'credential',
      'issue',
      '--lei',
      OTHER_LEI,
      '--subject',
      SUBJECT,
      '--gleif-file',
      GLEIF_FILE,
    );
    assert.equal(result.code, 1);
    assert.match(
      result.stderr,
      /GLEIF returned LEI "00000000000000000098" but "00000000000000000195" was requested/,
    );
  });

  it('refuses to issue a credential to the issuer itself', async () => {
    const root = freshRoot();
    const created = await issuer(root);
    const result = await issueLei(root, '--subject', created.did);
    assert.equal(result.code, 1);
    assert.match(result.stderr, /OtlLeiCredential may not be self-issued/);
  });

  it('requires --lei and --subject', async () => {
    const root = freshRoot();
    await issuer(root);
    const noLei = await otl(root, 'credential', 'issue', '--subject', SUBJECT);
    assert.equal(noLei.code, 1);
    assert.match(noLei.stderr, /Missing required option --lei/);
    assert.match(noLei.stderr, /20-character ISO 17442 code/);

    const noSubject = await otl(root, 'credential', 'issue', '--lei', LEI);
    assert.equal(noSubject.code, 1);
    assert.match(noSubject.stderr, /Missing required option --subject/);
  });

  it('refuses an invalid --list-id before issuing anything', async () => {
    const root = freshRoot();
    const created = await issuer(root);
    const result = await issueLei(root, '--list-id', 'a b');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /Invalid --list-id "a b"/);
    assert.equal(existsSync(join(didDirOf(root, created.scid), 'issued.json')), false);
  });

  it('publishes to a named status list and keeps the issuance index out of export/', async () => {
    const root = freshRoot();
    const created = await issuer(root);
    const result = await issueLei(root, '--list-id', 'custom-1', '--json');
    assert.equal(result.code, 0, result.stderr);

    const body = JSON.parse(result.stdout) as { credential: IssuedCredential };
    assert.equal(
      body.credential.credentialStatus?.[0]?.id.startsWith(
        'https://lou.example.org/.well-known/status-lists/custom-1#',
      ),
      true,
    );
    assert.equal(existsSync(statusListFile(created.exportDir, 'custom-1')), true);
    assert.equal(
      existsSync(statusListFile(created.exportDir, '1')),
      false,
      'the default list is not touched',
    );

    assert.equal(
      existsSync(join(created.exportDir, 'issued.json')),
      false,
      'the index must never be published',
    );
    const record = issuedRecords(root, created.scid)[body.credential.id];
    assert.equal(record?.listId, 'custom-1');
    assert.equal(record.subject, SUBJECT);
  });

  it('gives each credential its own slot in the status list', async () => {
    const root = freshRoot();
    const created = await issuer(root);
    const first = JSON.parse((await issueLei(root, '--json')).stdout) as { credential: IssuedCredential };
    const second = JSON.parse((await issueLei(root, '--json')).stdout) as { credential: IssuedCredential };

    const records = issuedRecords(root, created.scid);
    const firstIndex = records[first.credential.id]?.index;
    const secondIndex = records[second.credential.id]?.index;
    assert.equal(typeof firstIndex, 'number');
    assert.equal(typeof secondIndex, 'number');
    assert.notEqual(firstIndex, secondIndex);
  });
});

describe('CLI in-process - hosting credentials', () => {
  it('issues a hosting credential and returns both it and the list in JSON mode', async () => {
    const root = freshRoot();
    await issuer(root);
    const result = await issueHosting(root, '--json');
    assert.equal(result.code, 0, result.stderr);
    const body = JSON.parse(result.stdout) as {
      credential: IssuedCredential;
      statusList: StatusListCredential;
    };
    assert.deepEqual(body.credential.type, ['VerifiableCredential', 'OtlHostingCredential']);
    assert.equal(body.credential.credentialSubject.commonName, 'Example VASP');
    assert.equal(body.credential.validUntil, undefined, 'spec 4.13 does not require validUntil');
    assert.equal(body.statusList.credentialSubject.encodedList.length > 0, true);
  });

  it('confirms a hosting issuance in human mode', async () => {
    const root = freshRoot();
    await issuer(root);
    const result = await issueHosting(root);
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stdout, /^Issued urn:uuid:\S+ to did:webvh:\S+$/m);
  });

  it('drops blank watcher entries and keeps the rest', async () => {
    const root = freshRoot();
    await issuer(root);
    const result = await issueHosting(
      root,
      '--watchers',
      ' , ,https://watcher-a.example.net, https://watcher-b.example.net',
      '--json',
    );
    assert.equal(result.code, 0, result.stderr);
    const body = JSON.parse(result.stdout) as { credential: IssuedCredential };
    assert.deepEqual(body.credential.credentialSubject.watchers, [
      'https://watcher-a.example.net',
      'https://watcher-b.example.net',
    ]);
  });

  it('honours --valid-until when given', async () => {
    const root = freshRoot();
    await issuer(root);
    const until = shiftIso(RENEWAL_DATE, -DAY_MS);
    const result = await issueHosting(root, '--valid-until', until, '--json');
    assert.equal(result.code, 0, result.stderr);
    const body = JSON.parse(result.stdout) as { credential: IssuedCredential };
    assert.equal(body.credential.validUntil, until);
  });

  it('requires --subject and --common-name, with a hint for the common name', async () => {
    const root = freshRoot();
    await issuer(root);
    const noSubject = await otl(root, 'credential', 'issue-hosting', '--common-name', 'Example VASP');
    assert.equal(noSubject.code, 1);
    assert.match(noSubject.stderr, /Missing required option --subject/);

    const noName = await otl(root, 'credential', 'issue-hosting', '--subject', SUBJECT);
    assert.equal(noName.code, 1);
    assert.match(noName.stderr, /Missing required option --common-name/);
    assert.match(noName.stderr, /The name the participant is known by/);
  });

  it('refuses a non-HTTPS watcher at issuance', async () => {
    const root = freshRoot();
    await issuer(root);
    const result = await issueHosting(root, '--watchers', 'http://watcher-a.example.net');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /https/);
  });
});

describe('CLI in-process - revocation', () => {
  it('revokes an issued credential, sets its bit, and reports the index', async () => {
    const root = freshRoot();
    const created = await issuer(root);
    const issued = JSON.parse((await issueLei(root, '--json')).stdout) as { credential: IssuedCredential };
    const index = issuedRecords(root, created.scid)[issued.credential.id]?.index;
    assert.notEqual(index, undefined);

    const revoked = await otl(root, 'credential', 'revoke', '--credential', issued.credential.id);
    assert.equal(revoked.code, 0, revoked.stderr);
    assert.ok(
      revoked.stdout.split('\n').includes(`Revoked ${issued.credential.id} (index ${String(index)})`),
      revoked.stdout,
    );

    const listed = await otl(root, 'credential', 'status-list');
    assert.ok(listed.stdout.includes(`\n  revoked: ${String(index)}\n`), listed.stdout);
  });

  it('reports a second revocation as already revoked, in JSON and human modes', async () => {
    const root = freshRoot();
    await issuer(root);
    const issued = JSON.parse((await issueLei(root, '--json')).stdout) as { credential: IssuedCredential };
    const id = issued.credential.id;

    const first = await otl(root, 'credential', 'revoke', '--credential', id, '--json');
    assert.equal(first.code, 0, first.stderr);
    assert.equal((JSON.parse(first.stdout) as { alreadyRevoked: boolean }).alreadyRevoked, false);

    const second = await otl(root, 'credential', 'revoke', '--credential', id, '--json');
    assert.equal(second.code, 0, second.stderr);
    const body = JSON.parse(second.stdout) as {
      credentialId: string;
      alreadyRevoked: boolean;
      index: number;
    };
    assert.equal(body.credentialId, id);
    assert.equal(body.alreadyRevoked, true);

    const humanAgain = await otl(root, 'credential', 'revoke', '--credential', id);
    assert.ok(
      humanAgain.stdout.split('\n').includes(`${id} was already revoked (index ${String(body.index)})`),
      humanAgain.stdout,
    );
  });

  it('refuses a credential this DID did not issue', async () => {
    const root = freshRoot();
    await issuer(root);
    const result = await otl(root, 'credential', 'revoke', '--credential', 'urn:uuid:not-ours');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /has no record of issuing "urn:uuid:not-ours"/);
    assert.match(result.stderr, /Only the issuer can revoke/);
  });

  it('requires --credential', async () => {
    const root = freshRoot();
    await issuer(root);
    const result = await otl(root, 'credential', 'revoke');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /Missing required option --credential/);
  });
});

describe('CLI in-process - status lists', () => {
  it('reports that no list exists before the first issuance', async () => {
    const root = freshRoot();
    await issuer(root);
    const result = await otl(root, 'credential', 'status-list');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /has published no status list 1/);
    assert.match(result.stderr, /A list is created when the first credential is issued/);
  });

  it('prints the list URL, size and validity in human mode', async () => {
    const root = freshRoot();
    await issuer(root);
    await issueLei(root);
    const result = await otl(root, 'credential', 'status-list');
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stdout, /^https:\/\/lou\.example\.org\/\.well-known\/status-lists\/1$/m);
    assert.match(result.stdout, /^ {2}entries: \d+$/m);
    assert.match(result.stdout, /^ {2}revoked: none$/m);
    assert.match(result.stdout, /^ {2}valid until: \S+$/m);
    assert.doesNotMatch(result.stdout, /EXPIRED/);
    assert.doesNotMatch(result.stderr, /has expired/);
  });

  it('flags an expired list and points at refresh-status', async () => {
    const root = freshRoot();
    const created = await issuer(root);
    await issueLei(root);
    const expired = hoursAgo(1);
    editStatusList(created.exportDir, '1', (list) => {
      list['validUntil'] = expired;
    });

    const result = await otl(root, 'credential', 'status-list');
    assert.equal(result.code, 0, result.stderr);
    assert.ok(result.stdout.split('\n').includes(`  valid until: ${expired} (EXPIRED)`), result.stdout);
    assert.match(result.stderr, /This list has expired/);
    assert.match(result.stderr, /otl credential refresh-status --list-id 1/);
  });

  it('omits the validity line for a list that carries no validUntil', async () => {
    const root = freshRoot();
    const created = await issuer(root);
    await issueLei(root);
    editStatusList(created.exportDir, '1', (list) => {
      delete list['validUntil'];
    });

    const result = await otl(root, 'credential', 'status-list');
    assert.equal(result.code, 0, result.stderr);
    assert.doesNotMatch(result.stdout, /valid until/);
  });

  it('prints the full status list credential in JSON mode', async () => {
    const root = freshRoot();
    await issuer(root);
    await issueLei(root);
    const result = await otl(root, 'credential', 'status-list', '--json');
    assert.equal(result.code, 0, result.stderr);
    const list = JSON.parse(result.stdout) as StatusListCredential;
    assert.deepEqual(list.type, ['VerifiableCredential', 'BitstringStatusListCredential']);
  });

  it('refuses a --list-id that could escape the export tree', async () => {
    const root = freshRoot();
    await issuer(root);
    for (const bad of ['../../keys', 'a/b', '']) {
      const result = await otl(root, 'credential', 'status-list', `--list-id=${bad}`);
      assert.equal(result.code, 1, bad);
      assert.match(result.stderr, /Invalid --list-id/, bad);
    }
  });
});

describe('CLI in-process - refresh-status', () => {
  it('requires a published list before it will re-sign', async () => {
    const root = freshRoot();
    await issuer(root);
    const result = await otl(root, 'credential', 'refresh-status');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /has published no status list 1/);
  });

  it('re-signs with a later validity and the same bits, keeping revocations', async () => {
    const root = freshRoot();
    const created = await issuer(root);
    const issued = JSON.parse((await issueLei(root, '--json')).stdout) as { credential: IssuedCredential };
    assert.equal((await otl(root, 'credential', 'revoke', '--credential', issued.credential.id)).code, 0);

    // Make the list look past its lifetime, so the refresh has a clear later
    // validity to move to without depending on the wall clock.
    const stale = hoursAgo(1);
    editStatusList(created.exportDir, '1', (list) => {
      list['validUntil'] = stale;
    });
    const before = JSON.parse(
      readFileSync(statusListFile(created.exportDir, '1'), 'utf8'),
    ) as StatusListCredential;

    const refreshed = await otl(root, 'credential', 'refresh-status', '--json');
    assert.equal(refreshed.code, 0, refreshed.stderr);
    const after = JSON.parse(refreshed.stdout) as StatusListCredential;

    assert.ok(Date.parse(after.validUntil ?? '') > Date.parse(stale));
    assert.equal(after.credentialSubject.encodedList, before.credentialSubject.encodedList);
    const listed = await otl(root, 'credential', 'status-list');
    assert.match(listed.stdout, /^ {2}revoked: \d+$/m);
  });

  it('confirms the re-signed validity and asks for a republish in human mode', async () => {
    const root = freshRoot();
    await issuer(root);
    await issueLei(root);
    const result = await otl(root, 'credential', 'refresh-status');
    assert.equal(result.code, 0, result.stderr);
    const lines = result.stdout.split('\n');
    assert.ok(
      lines.some((line) =>
        line.startsWith('Re-signed https://lou.example.org/.well-known/status-lists/1, valid until '),
      ),
      result.stdout,
    );
    assert.ok(
      lines.includes('  Publish the export directory again so verifiers see the new version.'),
      result.stdout,
    );
  });

  it('refuses an invalid --list-id', async () => {
    const root = freshRoot();
    await issuer(root);
    const result = await otl(root, 'credential', 'refresh-status', '--list-id', 'x/y');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /Invalid --list-id "x\/y"/);
  });
});

describe('CLI in-process - output format', () => {
  it('emits compact one-line JSON in --json mode', async () => {
    const root = freshRoot();
    await createDid(root);
    const result = await otl(root, 'did', 'list', '--json');
    assert.equal(result.stdout.trimEnd().split('\n').length, 1, result.stdout);
    assert.equal(Array.isArray(JSON.parse(result.stdout)), true);
  });

  it('indents JSON in human mode', async () => {
    const root = freshRoot();
    await createDid(root);
    const result = await otl(root, 'did', 'show');
    assert.match(result.stdout, /^\{\n {2}"@context": \[/);
  });

  it('keeps stdout to data alone in --json mode, with confirmations moved off it', async () => {
    const root = freshRoot();
    await createDid(root);
    const result = await otl(root, 'did', 'rotate', '--json');
    assert.equal(result.code, 0, result.stderr);
    assert.doesNotMatch(result.stdout, /Rotated the DID Management Key/);
    assert.equal((JSON.parse(result.stdout) as { rotated: boolean }).rotated, true);
    assert.match(result.stderr, /Every update rotates it under the rotate-every-entry policy/);
  });

  it('sends confirmations to stdout and warnings to stderr in human mode', async () => {
    const root = freshRoot();
    await createDid(root);
    const result = await otl(root, 'did', 'rotate');
    assert.match(result.stdout, /Rotated the DID Management Key — now at version/);
    assert.doesNotMatch(result.stdout, /Every update rotates it/);
    assert.match(result.stderr, /Every update rotates it under the rotate-every-entry policy/);
  });
});

describe('CLI in-process - store operations', () => {
  const storeAt = (root: string, preRotationPassphrase = PREROTATION_PASSPHRASE): Store =>
    new Store({ root, passphrase: PASSPHRASE, preRotationPassphrase });

  it('lists no DIDs before any exist, and ignores directories without metadata', async () => {
    const root = freshRoot();
    const store = storeAt(root);
    assert.deepEqual(store.listDids(), []);

    mkdirSync(join(root, 'dids', 'stray-directory'), { recursive: true });
    assert.deepEqual(store.listDids(), []);

    const created = await createDid(root);
    assert.deepEqual(
      store.listDids().map((m) => m.scid),
      [created.scid],
    );
  });

  it('reports an unknown SCID by name', () => {
    const store = storeAt(freshRoot());
    assert.throws(
      () => store.readMeta('QmNobody'),
      (error: unknown) => {
        assert.ok(error instanceof CliError);
        assert.match(error.message, /No local DID with SCID "QmNobody"/);
        return true;
      },
    );
  });

  it('reports whether the pre-rotation store is separate from the live one', () => {
    const root = freshRoot();
    assert.equal(storeAt(root).preRotationIsSeparate, true);
    assert.equal(storeAt(root, PASSPHRASE).preRotationIsSeparate, false);
  });

  it('removes a DID directory, and tolerates removing it twice', async () => {
    const root = freshRoot();
    const created = await createDid(root);
    const store = storeAt(root);
    store.removeDid(created.scid);
    assert.equal(existsSync(didDirOf(root, created.scid)), false);
    assert.doesNotThrow(() => {
      store.removeDid(created.scid);
    });
  });

  it('stores held credentials under sanitised names and lists them in filename order', () => {
    const root = freshRoot();
    const store = storeAt(root);
    const scid = 'QmHolder';
    assert.deepEqual(store.heldCredentials(scid), []);

    store.addHeldCredential(scid, 'urn:uuid:b-2', { n: 2 });
    const path = store.addHeldCredential(scid, 'urn:uuid:a/1 x', { n: 1 });
    assert.equal(path, join(store.heldCredentialsDir(scid), 'a_1_x.json'));

    // A stray non-JSON file in the directory must not be read as a credential.
    writeFileSync(join(store.heldCredentialsDir(scid), 'notes.txt'), 'not a credential');
    assert.deepEqual(store.heldCredentials(scid), [{ n: 1 }, { n: 2 }]);
  });

  it('falls back to a fixed name for an empty identifier and truncates a long one', () => {
    const root = freshRoot();
    const store = storeAt(root);
    const scid = 'QmHolder';

    const empty = store.addHeldCredential(scid, 'urn:uuid:', {});
    assert.equal(empty, join(store.heldCredentialsDir(scid), 'credential.json'));

    const long = store.addHeldCredential(scid, `urn:uuid:${'x'.repeat(200)}`, {});
    assert.equal(long.slice(long.lastIndexOf('/') + 1), `${'x'.repeat(80)}.json`);
  });

  it('keeps other settings in config.json when recording the active DID', () => {
    const root = freshRoot();
    const store = storeAt(root);
    assert.deepEqual(store.config(), {});

    writeFileSync(
      join(root, 'config.json'),
      JSON.stringify({ activeDid: 'did:webvh:QmOld:old.example', keep: 'me' }),
    );
    store.setActiveDid('did:webvh:QmNew:new.example');

    assert.equal(store.config().activeDid, 'did:webvh:QmNew:new.example');
    const raw = JSON.parse(readFileSync(join(root, 'config.json'), 'utf8')) as Record<string, unknown>;
    assert.equal(raw['keep'], 'me');
  });

  it('round-trips the trust perimeter through disk', () => {
    const root = freshRoot();
    const store = storeAt(root);
    assert.deepEqual(store.trustPerimeter().issuers(), []);

    const perimeter = new TrustPerimeter().addIssuer(
      'did:webvh:QmLou:lou.example.org',
      ['OtlLeiCredential'],
      'GLEIF LOU',
    );
    store.saveTrustPerimeter(perimeter);

    const reloaded = storeAt(root).trustPerimeter().issuers();
    assert.equal(reloaded.length, 1);
    assert.equal(reloaded[0]?.did, 'did:webvh:QmLou:lou.example.org');
    assert.equal(reloaded[0].note, 'GLEIF LOU');
  });

  it('starts a log when appending to a DID that has none', async () => {
    const root = freshRoot();
    const created = await createDid(root);
    const [genesis] = readEntries(root, created.scid);
    assert.ok(genesis !== undefined);
    rmSync(logPathOf(root, created.scid));

    storeAt(root).appendLogEntry(created.scid, genesis);
    assert.equal(readEntries(root, created.scid).length, 1);
  });

  it('writes an empty did.jsonl and no did.json when there are no entries', async () => {
    const root = freshRoot();
    const created = await createDid(root);
    const didJson = join(created.exportDir, '.well-known', 'did.json');
    rmSync(didJson);

    storeAt(root).writeLog(created.scid, []);
    assert.equal(readFileSync(join(created.exportDir, '.well-known', 'did.jsonl'), 'utf8'), '\n');
    assert.equal(existsSync(didJson), false);
  });

  it('keeps the live and pre-rotation key directories apart after creation', async () => {
    const root = freshRoot();
    const created = await createDid(root);
    const live = readdirSync(join(didDirOf(root, created.scid), 'keys'));
    const committed = readdirSync(join(didDirOf(root, created.scid), 'prerotation'));
    assert.equal(
      live.some((f) => f.startsWith('did-management-1')),
      false,
    );
    assert.equal(committed.includes('did-management-1.json'), true);
  });
});
