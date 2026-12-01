/**
 * Check that the package versions staged on npm match a local rebuild of a tag.
 *
 * The release workflow stages every package on npm and a maintainer then
 * approves them. This script gives the maintainer an independent check to run
 * in between: it builds the tag on this machine, packs each package, downloads
 * the staged tarball of the same version and compares the two file by file. It
 * exits with 0 only when every package is identical, so an approval can wait
 * for the result.
 *
 * Usage:
 *   npm stage list --json > staged.json
 *   node scripts/verify-staged.mjs --tag v1.2.3 --staged staged.json --tooling <directory>
 *
 * --tag       The release tag, such as v1.2.3. It must exist in the local clone.
 * --staged    The output of `npm stage list --json`, or - to read it from stdin.
 * --tooling   A directory whose node_modules holds TypeScript and @types/node and
 *             nothing else the build needs. TypeScript must be the version that
 *             the tag's package-lock.json pins, because the compiler decides the
 *             emitted files, and the script refuses any other version. Install it
 *             into an empty directory, and run `npm audit signatures` there.
 * --repo      The clone that holds the tag, which defaults to this repository.
 * --allow-unstaged  Do not fail when a package of the tag is not staged, which is
 *             the case for a package that is already published.
 * --keep      Keep the temporary directory so that the files can be inspected.
 *
 * The packages have no third-party runtime dependencies, so the build installs
 * nothing from a registry. The script never publishes, approves or rejects
 * anything. It needs npm 11.15.0 or later, and an npm session that is allowed
 * to download staged packages. It does not use the staged package's own
 * shasum for the verdict, which rests on the comparison of file contents.
 */

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  cpSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative, sep } from 'node:path';

const REGISTRY = 'https://registry.npmjs.org/';
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const TAG = /^v(\d+\.\d+\.\d+)$/;
const MAX_BUFFER = 512 * 1024 * 1024;

class UsageError extends Error {}

function parseArguments(argv) {
  const options = {
    tag: undefined,
    staged: undefined,
    tooling: undefined,
    repo: join(import.meta.dirname, '..'),
    keep: false,
    allowUnstaged: false,
  };
  for (let index = 0; index < argv.length; index++) {
    const argument = argv[index];
    if (argument === '--keep') {
      options.keep = true;
    } else if (argument === '--allow-unstaged') {
      options.allowUnstaged = true;
    } else if (
      argument === '--tag' ||
      argument === '--staged' ||
      argument === '--tooling' ||
      argument === '--repo'
    ) {
      index++;
      const value = argv[index];
      if (value === undefined) throw new UsageError(`${argument} needs a value`);
      options[argument.slice(2)] = value;
    } else {
      throw new UsageError(`unknown argument ${String(argument)}`);
    }
  }
  if (options.tag === undefined || options.staged === undefined || options.tooling === undefined) {
    throw new UsageError('--tag, --staged and --tooling are all required');
  }
  if (!TAG.test(options.tag)) throw new UsageError('the tag must look like v1.2.3');
  return options;
}

/** Run a command, return its standard output as text and throw on any failure. */
function run(command, args, options = {}) {
  const result = spawnSync(command, args, { encoding: 'utf8', maxBuffer: MAX_BUFFER, ...options });
  if (result.error !== undefined) throw result.error;
  if (result.status !== 0) {
    throw new Error(
      `${command} ${args.join(' ')} failed with status ${String(result.status)}: ${result.stderr}`,
    );
  }
  return result.stdout;
}

/** The environment for the compiler and the helper scripts, which need nothing but a path. */
const buildEnvironment = { PATH: process.env['PATH'] ?? '' };

/** Read and validate the output of `npm stage list --json`. */
function readStagedItems(source) {
  const text = source === '-' ? readFileSync(0, 'utf8') : readFileSync(source, 'utf8');
  const items = JSON.parse(text);
  if (!Array.isArray(items)) throw new UsageError('the staged list must be a JSON array');
  for (const item of items) {
    const valid =
      typeof item === 'object' &&
      item !== null &&
      typeof item.id === 'string' &&
      UUID.test(item.id) &&
      typeof item.packageName === 'string' &&
      typeof item.version === 'string';
    if (!valid) throw new UsageError('every staged item needs a UUID id, a packageName and a version');
  }
  return items;
}

/** Unpack the tag into `directory` from the object database, never from a working tree. */
function exportTag(repository, tag, directory) {
  const lookup = spawnSync(
    'git',
    ['-C', repository, 'rev-parse', '--verify', '--quiet', `refs/tags/${tag}^{commit}`],
    {
      encoding: 'utf8',
    },
  );
  const commit = lookup.stdout.trim();
  if (lookup.status !== 0 || commit === '') throw new Error(`the tag ${tag} was not found in ${repository}`);
  const archive = spawnSync('git', ['-C', repository, 'archive', '--format=tar', commit], {
    maxBuffer: MAX_BUFFER,
  });
  if (archive.error !== undefined) throw archive.error;
  if (archive.status !== 0) throw new Error(`git archive failed: ${String(archive.stderr)}`);
  const extract = spawnSync('tar', ['-x', '-C', directory], { input: archive.stdout, maxBuffer: MAX_BUFFER });
  if (extract.error !== undefined) throw extract.error;
  if (extract.status !== 0) throw new Error(`could not unpack the tag: ${String(extract.stderr)}`);
  return commit;
}

/** The workspace packages of a checkout that npm would publish. */
function readPackages(checkout) {
  const packagesDirectory = join(checkout, 'packages');
  return readdirSync(packagesDirectory)
    .sort()
    .map((directory) => {
      const path = join(packagesDirectory, directory);
      return { directory, path, manifest: JSON.parse(readFileSync(join(path, 'package.json'), 'utf8')) };
    })
    .filter(({ manifest }) => manifest.private !== true);
}

/** Build the checkout with the caller's TypeScript and no other install. */
function build(checkout, tooling, expectedVersion, packages) {
  const compiler = join(tooling, 'node_modules', 'typescript');
  const installed = JSON.parse(readFileSync(join(compiler, 'package.json'), 'utf8')).version;
  const lock = JSON.parse(readFileSync(join(checkout, 'package-lock.json'), 'utf8'));
  const pinned = lock.packages?.['node_modules/typescript']?.version;
  if (pinned === undefined) throw new Error('package-lock.json does not pin typescript');
  if (installed !== pinned) {
    throw new Error(`the tooling has typescript ${installed} but the tag pins ${pinned}`);
  }

  for (const { manifest, directory } of packages) {
    if (manifest.version !== expectedVersion) {
      throw new Error(`packages/${directory} is at ${manifest.version}, not ${expectedVersion}`);
    }
  }

  // The tooling's node_modules is copied so that TypeScript can find its own
  // dependencies, and each workspace package is linked where npm would link it.
  const modules = join(checkout, 'node_modules');
  cpSync(join(tooling, 'node_modules'), modules, { recursive: true });
  const scope = join(modules, '@open-transaction-layer');
  mkdirSync(scope, { recursive: true });
  for (const { manifest, directory } of packages) {
    symlinkSync(join('..', '..', 'packages', directory), join(scope, manifest.name.split('/')[1]), 'dir');
  }

  const options = { cwd: checkout, env: buildEnvironment };
  run(process.execPath, ['scripts/sync-legal-files.mjs'], options);
  run(process.execPath, [join(compiler, 'bin', 'tsc'), '--build', 'tsconfig.build.json'], options);
  return installed;
}

/** The only tarball in a directory. */
function onlyTarball(directory) {
  const tarballs = readdirSync(directory).filter((name) => name.endsWith('.tgz'));
  if (tarballs.length !== 1)
    throw new Error(`expected one tarball in ${directory}, found ${String(tarballs.length)}`);
  return join(directory, tarballs[0]);
}

/**
 * Extract a tarball into `destination` and return its files by relative path.
 * The names are checked before extraction and the result is checked after it,
 * so a tarball that tries to write elsewhere or to plant a link fails.
 */
function extractAndHash(tarball, destination) {
  const names = run('tar', ['-tzf', tarball])
    .split('\n')
    .filter((name) => name !== '');
  for (const name of names) {
    const segments = name.split('/');
    if (name.startsWith('/') || segments.includes('..') || segments[0] !== 'package') {
      throw new Error(`${tarball} holds an unexpected path: ${name}`);
    }
  }
  mkdirSync(destination, { recursive: true });
  run('tar', ['-xzf', tarball, '-C', destination]);
  const top = readdirSync(destination);
  if (top.length !== 1 || top[0] !== 'package')
    throw new Error(`${tarball} did not extract to package/ alone`);

  const root = join(destination, 'package');
  const files = new Map();
  const visit = (current) => {
    for (const entry of readdirSync(current, { withFileTypes: true })) {
      const path = join(current, entry.name);
      if (entry.isDirectory()) {
        visit(path);
      } else if (entry.isFile()) {
        files.set(relative(root, path).split(sep).join('/'), {
          sha256: createHash('sha256').update(readFileSync(path)).digest('hex'),
          executable: (lstatSync(path).mode & 0o111) !== 0,
        });
      } else {
        throw new Error(`${tarball} holds ${relative(root, path)}, which is not a regular file`);
      }
    }
  };
  visit(root);
  return files;
}

/** What differs between two sets of files. */
function compare(local, staged) {
  const differences = [];
  for (const [path, file] of [...local].sort(([a], [b]) => (a < b ? -1 : 1))) {
    const other = staged.get(path);
    if (other === undefined) {
      differences.push(`${path}: only in the local build`);
    } else if (other.sha256 !== file.sha256) {
      differences.push(
        `${path}: contents differ (local ${file.sha256.slice(0, 12)}, staged ${other.sha256.slice(0, 12)})`,
      );
    } else if (other.executable !== file.executable) {
      differences.push(`${path}: executable bit differs`);
    }
  }
  for (const path of [...staged.keys()].sort()) {
    if (!local.has(path)) differences.push(`${path}: only in the staged package`);
  }
  return differences;
}

function printTable(rows) {
  const columns = ['package', 'version', 'stage id', 'files', 'result'];
  const widths = columns.map((column, index) =>
    Math.max(column.length, ...rows.map((row) => row[index].length)),
  );
  const line = (cells) =>
    cells
      .map((cell, index) => cell.padEnd(widths[index]))
      .join('  ')
      .trimEnd();
  console.log(line(columns));
  console.log(line(widths.map((width) => '-'.repeat(width))));
  for (const row of rows) console.log(line(row));
}

function verify(options, work) {
  const items = readStagedItems(options.staged);
  const checkout = join(work, 'source');
  mkdirSync(checkout);
  const commit = exportTag(options.repo, options.tag, checkout);
  const version = options.tag.slice(1);
  const packages = readPackages(checkout);
  const compilerVersion = build(checkout, options.tooling, version, packages);
  console.log(`tag ${options.tag} is commit ${commit}, built with typescript ${compilerVersion}\n`);

  const forThisVersion = items.filter((item) => item.version === version);
  const ignored = items.length - forThisVersion.length;
  const rows = [];
  const problems = [];
  const known = new Set(packages.map(({ manifest }) => manifest.name));

  for (const item of forThisVersion) {
    if (!known.has(item.packageName))
      problems.push(`${item.packageName}@${version} is staged but is not a package of the tag`);
  }

  for (const { manifest, directory, path } of packages) {
    const matches = forThisVersion.filter((item) => item.packageName === manifest.name);
    if (matches.length === 0) {
      rows.push([manifest.name, version, '-', '-', 'NOT STAGED']);
      if (!options.allowUnstaged) problems.push(`${manifest.name}@${version} is not staged`);
      continue;
    }
    if (matches.length > 1) {
      rows.push([manifest.name, version, '-', '-', 'DUPLICATE']);
      problems.push(`${manifest.name}@${version} is staged ${String(matches.length)} times`);
      continue;
    }
    const [item] = matches;
    try {
      const localDirectory = join(work, 'local', directory);
      mkdirSync(localDirectory, { recursive: true });
      run('npm', ['pack', '--ignore-scripts', '--pack-destination', localDirectory], { cwd: path });
      const stagedDirectory = join(work, 'downloaded', directory);
      mkdirSync(stagedDirectory, { recursive: true });
      // The command writes the tarball into its working directory, so each
      // package gets a directory of its own.
      run('npm', ['stage', 'download', item.id, '--registry', REGISTRY], { cwd: stagedDirectory });

      const local = extractAndHash(onlyTarball(localDirectory), join(work, 'extracted-local', directory));
      const staged = extractAndHash(onlyTarball(stagedDirectory), join(work, 'extracted-staged', directory));
      const differences = compare(local, staged);
      rows.push([
        manifest.name,
        version,
        item.id,
        String(local.size),
        differences.length === 0 ? 'identical' : 'DIFFERENT',
      ]);
      for (const difference of differences) problems.push(`${manifest.name}: ${difference}`);
    } catch (error) {
      rows.push([manifest.name, version, item.id, '-', 'ERROR']);
      problems.push(`${manifest.name}: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  printTable(rows);
  if (ignored > 0) console.log(`\n${String(ignored)} staged item(s) of other versions were ignored`);
  if (problems.length > 0) {
    console.log('\nProblems:');
    for (const problem of problems) console.log(`  ${problem}`);
    console.log('\nDo not approve these staged versions until the differences are explained.');
    return false;
  }
  console.log('\nEvery staged package is identical to the local build of the tag.');
  return true;
}

let work;
let keep = false;
try {
  const options = parseArguments(process.argv.slice(2));
  keep = options.keep;
  work = mkdtempSync(join(tmpdir(), 'verify-staged-'));
  process.exitCode = verify(options, work) ? 0 : 1;
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = error instanceof UsageError ? 2 : 1;
} finally {
  if (work !== undefined) {
    if (keep) console.log(`\nfiles kept in ${work}`);
    else rmSync(work, { recursive: true, force: true });
  }
}
