/**
 * Commit the staged changes to a branch through the GitHub API.
 *
 * A commit made with `git commit` inside a workflow is unsigned, and the
 * repository requires verified signatures. A commit created through the
 * `createCommitOnBranch` mutation is signed by GitHub itself, so the release
 * pull request can be verified without a signing key or any other secret
 * existing anywhere.
 *
 * Usage: node scripts/commit-via-api.mjs <branch> <headline> [--dry-run]
 *
 * The branch must already point at the commit that the working tree was
 * checked out from, because that commit is sent as the expected head and the
 * API refuses the commit if the branch has moved. The changes are those staged
 * with `git add`, compared with HEAD. The environment supplies
 * GITHUB_REPOSITORY and GITHUB_TOKEN.
 */

import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

const arguments_ = process.argv.slice(2);
const dryRun = arguments_.includes('--dry-run');
const [branch, headline] = arguments_.filter((argument) => !argument.startsWith('--'));
if (branch === undefined || headline === undefined) {
  console.error('usage: node scripts/commit-via-api.mjs <branch> <headline> [--dry-run]');
  process.exit(2);
}

const git = (...gitArguments) =>
  execFileSync('git', gitArguments, { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 });

const head = git('rev-parse', 'HEAD').trim();
const fields = git('diff', '--cached', '--name-status', '--no-renames', '-z', 'HEAD').split('\0');
fields.pop();

const additions = [];
const deletions = [];
for (let index = 0; index < fields.length; index += 2) {
  const status = fields[index];
  const path = fields[index + 1];
  if (path === undefined) throw new Error('could not read the list of staged changes');
  if (status === 'A' || status === 'M') {
    additions.push({ path, contents: readFileSync(path).toString('base64') });
  } else if (status === 'D') {
    deletions.push({ path });
  } else {
    throw new Error(`cannot commit ${path}, whose change is of kind ${String(status)}`);
  }
}
if (additions.length + deletions.length === 0) {
  console.log('nothing is staged, so nothing was committed');
  process.exit(0);
}

const repository = process.env['GITHUB_REPOSITORY'] ?? '';
const input = {
  branch: { repositoryNameWithOwner: repository, branchName: branch },
  message: { headline },
  expectedHeadOid: head,
  fileChanges: { additions, deletions },
};

if (dryRun) {
  console.log(
    JSON.stringify(
      {
        ...input,
        fileChanges: {
          additions: additions.map(({ path }) => path),
          deletions: deletions.map(({ path }) => path),
        },
      },
      null,
      2,
    ),
  );
  process.exit(0);
}

const token = process.env['GITHUB_TOKEN'] ?? '';
if (repository === '' || token === '') {
  console.error('GITHUB_REPOSITORY and GITHUB_TOKEN must be set');
  process.exit(2);
}

const query = `mutation ($input: CreateCommitOnBranchInput!) {
  createCommitOnBranch(input: $input) { commit { oid signature { isValid state } } }
}`;
const response = await fetch('https://api.github.com/graphql', {
  method: 'POST',
  headers: {
    Authorization: `Bearer ${token}`,
    'Content-Type': 'application/json',
    'User-Agent': 'release-commit',
  },
  body: JSON.stringify({ query, variables: { input } }),
});
const body = await response.json();
if (!response.ok || body.errors !== undefined || body.data?.createCommitOnBranch?.commit === undefined) {
  console.error(`the commit was not created: ${JSON.stringify(body.errors ?? body)}`);
  process.exit(1);
}
const { oid, signature } = body.data.createCommitOnBranch.commit;
console.log(`committed ${oid}, signature ${signature?.state ?? 'not yet reported'}`);
