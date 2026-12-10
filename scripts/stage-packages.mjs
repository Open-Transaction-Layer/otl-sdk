/**
 * Stage every package version that is not yet on npm.
 *
 * Staging uploads a version without making it public. It goes live only when a
 * maintainer approves it on npm with two-factor authentication, so a build
 * that is compromised cannot publish by itself. A version that is already
 * published is skipped, which lets a failed run be started again.
 *
 * Usage: node scripts/stage-packages.mjs [--dry-run]
 *
 * Run it from the repository root after the packages are built. It needs npm
 * 11.15.0 or later and, outside a dry run, the workflow identity that npm's
 * trusted publisher configuration accepts.
 */

import { execFileSync, spawnSync } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const REGISTRY = 'https://registry.npmjs.org/';
const dryRun = process.argv.includes('--dry-run');

const packagesDirectory = join(import.meta.dirname, '..', 'packages');

/** Whether `name@version` is on the registry, treating anything but "not found" as a failure. */
function isPublished(name, version) {
  const result = spawnSync('npm', ['view', `${name}@${version}`, 'version', '--registry', REGISTRY], {
    encoding: 'utf8',
  });
  if (result.status === 0) return true;
  if (`${result.stderr}${result.stdout}`.includes('E404')) return false;
  throw new Error(`could not tell whether ${name}@${version} is published: ${result.stderr}`);
}

function stagePackages() {
  const packages = readdirSync(packagesDirectory)
    .sort()
    .map((directory) => {
      const path = join(packagesDirectory, directory);
      return { path, manifest: JSON.parse(readFileSync(join(path, 'package.json'), 'utf8')) };
    })
    .filter(({ manifest }) => manifest.private !== true);

  const staged = [];
  const skipped = [];
  for (const { path, manifest } of packages) {
    const { name, version } = manifest;
    if (isPublished(name, version)) {
      console.log(`${name}@${version} is already published, skipping`);
      skipped.push(`${name}@${version}`);
      continue;
    }
    console.log(`staging ${name}@${version}`);
    // The build has already run, so package lifecycle scripts have no reason to run in this job.
    const stageArguments = ['stage', 'publish', '--access', 'public', '--provenance', '--ignore-scripts'];
    if (dryRun) stageArguments.push('--dry-run');
    execFileSync('npm', stageArguments, { cwd: path, stdio: 'inherit' });
    staged.push(`${name}@${version}`);
  }

  console.log(`\nstaged ${String(staged.length)}, already published ${String(skipped.length)}`);
  if (staged.length > 0 && !dryRun) {
    console.log(
      'A maintainer must now approve the staged versions on npm, which asks for two-factor authentication.',
    );
  }
}

try {
  stagePackages();
} catch (error) {
  console.error(`::error::${error instanceof Error ? error.message : String(error)}`);
  process.exit(1);
}
