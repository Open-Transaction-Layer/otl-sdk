# Releasing

The packages in this repository are versioned together and published to npm
from a GitHub release. Nothing is published when a pull request merges, so a
release is always a decision that a maintainer makes.

## Steps

1. Every change that affects a published package carries a changeset, which is
   created with `npx changeset` and describes the change for the changelog.
2. When changesets reach `main`, the version workflow opens or updates a pull
   request titled "chore(release): version packages" that bumps the versions and
   writes the changelogs, in a commit that GitHub signs. A pull request opened by a workflow does not start other
   workflows, so push an empty commit to its branch, or close and reopen it, to
   run the required checks.
3. A maintainer reviews that pull request, reads the changelog text as a
   reader of the public repository would, and merges it.
4. A maintainer then pushes a signed tag, `v` followed by the new version, such
   as `v0.3.0`, on the merge commit on `main`, from their own machine, because a
   tag pushed by a workflow would not start another workflow.
5. The draft release workflow checks the tag, builds the software bills of
   materials described below, attests them and opens a draft release with them
   attached. The maintainer reads the generated notes, edits them and publishes
   the draft. Releases are immutable, so the files must be on the draft before
   it is published.
6. Publishing the release starts the release workflow. It checks the release,
   runs the full check and then waits for a reviewer to approve the `release`
   deployment before it contacts npm.
7. After approval the workflow stages every package version that is not yet on
   npm, with a provenance attestation. Staging uploads the versions without making
   them public, and nothing is pushed back to the repository.
8. A maintainer verifies the staged versions with `scripts/verify-staged.mjs`,
   as described below, and then approves them on npm, either on the staged
   packages page of npm or with `npm stage approve`, and npm asks for two-factor
   authentication. Only then do the versions become public. A staged version that
   looks wrong is rejected instead, and if a run fails after staging some packages,
   reject those staged versions on npm before running the workflow again.

## Verifying the staged versions before approval

The staged tarballs are built by the release workflow, so approving them on
trust would mean trusting that workflow's build. The maintainer can check them
independently, between the workflow staging the packages and the approval on
npm, by rebuilding the tag on their own machine and comparing the result with
what was staged.

1. Fetch the tag into a local clone and keep it as it is, because the script
   builds from the tagged commit in the Git object database and not from the
   working tree.
2. Create a directory that holds TypeScript and `@types/node` and nothing else,
   using the versions that `package-lock.json` pins at the tag, because the
   compiler version decides the emitted files and the script refuses any other
   version of TypeScript. Run `npm audit signatures` in that directory.

   ```bash
   mkdir verify-tooling && cd verify-tooling
   npm init --yes
   npm install --ignore-scripts --save-exact typescript@<pinned version> @types/node@<pinned version>
   npm audit signatures
   ```

3. Save the list of staged versions and run the script from the repository root,
   naming the tag, the list and the tooling directory.

   ```bash
   npm stage list --json > staged.json
   node scripts/verify-staged.mjs --tag v1.2.3 --staged staged.json --tooling ../verify-tooling
   ```

The script builds the tag in a temporary directory, which needs no package from
a registry because the packages have no third-party runtime dependencies. It
then packs every package, downloads the staged tarball of the same version with
`npm stage download`, extracts both and compares the files and their contents.
It prints one row for each package and exits with 0 only when every package
is identical. A package that is not staged, a staged version that is not a
package of the tag, and a tarball that contains anything other than regular
files under `package/` each make it exit with 1, so a staged version that
fails should be rejected on npm or investigated and must not be approved.
It never publishes, approves or rejects anything. Pass `--allow-unstaged` when a
package was already published by an earlier run and is therefore not staged.

## Software bill of materials

Each release carries two software bills of materials in the CycloneDX format.
`production.cdx.json` lists what a user of the packages receives, and
`build.cdx.json` adds the development tooling that built them. Both are written
from `package-lock.json` by the `npm sbom` command that npm provides, so they
need no extra dependency.

The draft release workflow generates the two files from the tagged commit with
the commands below, attaches them to the draft release and records a GitHub
attestation for each, so a reader can check that a file was produced by this
repository's workflow. Releases are immutable and a file cannot be added after
the draft is published, so a draft that lacks them must not be published.

```bash
mkdir sbom
npm sbom --package-lock-only --sbom-format cyclonedx --omit=dev > sbom/production.cdx.json
npm sbom --package-lock-only --sbom-format cyclonedx > sbom/build.cdx.json
```

The release workflow generates the same two files again from the tagged commit
and keeps them as the workflow artifact named `sbom` for 90 days. Comparing the
component lists of that artifact with the attached files confirms that they
describe the same lockfile. The `serialNumber` and `timestamp` fields differ on
every run, so a byte comparison is not expected to match.

## What the release workflow checks

The workflow treats the tag as untrusted input and stops before building
anything unless all of the following hold.

- The tag names a plain version, such as `v1.2.3`.
- The tagged commit is on `main`.
- Every package manifest carries exactly the version in the tag.
- No changeset is pending, which means the release pull request has been merged.

## Credentials

There is no npm token anywhere in this repository or its settings. Each
package on npm is configured to trust only this repository's release workflow
running in the `release` environment, and npm accepts the short-lived identity
that GitHub issues to that job. The job that opens the release pull request has
no access to that identity, and the job that stages the packages has no
permission to write to the repository.

The trust on each package allows staging and leaves out direct publishing. It is set
once per package with `npm trust github <package> --file release.yml
--repo Open-Transaction-Layer/otl-sdk --env release --allow-stage-publish`, and
`npm trust list <package>` shows what a package currently trusts.
