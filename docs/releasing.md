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
4. A maintainer then drafts a GitHub release whose tag is `v` followed by the
   new version, such as `v0.2.0`, created on the merge commit on `main`, adds the
   release notes and the software bill of materials described below, and
   publishes it.
5. Publishing the release starts the release workflow. It checks the release,
   runs the full check and then waits for a reviewer to approve the `release`
   deployment before it contacts npm.
6. After approval the workflow stages every package version that is not yet on
   npm, with a provenance attestation. Staging uploads the versions without making
   them public, and nothing is pushed back to the repository.
7. A maintainer approves the staged versions on npm, either on the staged
   packages page of npm or with `npm stage approve`, and npm asks for two-factor
   authentication. Only then do the versions become public. A staged version that
   looks wrong is rejected instead, and if a run fails after staging some packages,
   reject those staged versions on npm before running the workflow again.

## Software bill of materials

Each release carries two software bills of materials in the CycloneDX format.
`production.cdx.json` lists what a user of the packages receives, and
`build.cdx.json` adds the development tooling that built them. Both are written
from `package-lock.json` by the `npm sbom` command that npm provides, so they
need no extra dependency.

Files cannot be added to a release once it is published, so the maintainer
generates the two files before publishing the draft release and attaches them to
it. Run this from the repository root with the merge commit checked out.

```bash
mkdir sbom
npm sbom --package-lock-only --sbom-format cyclonedx --omit=dev > sbom/production.cdx.json
npm sbom --package-lock-only --sbom-format cyclonedx > sbom/build.cdx.json
```

The release workflow generates the same two files from the tagged commit and
keeps them as the workflow artifact named `sbom` for 90 days, which is the
retention that the workflow sets. Comparing the component lists of that artifact
with the attached files confirms that they describe the same lockfile. The
`serialNumber` and `timestamp` fields differ on every run, so a byte comparison
is not expected to match.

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
