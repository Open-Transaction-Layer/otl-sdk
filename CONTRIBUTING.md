# Contributing

Thanks for your interest in the OTL Identity layer.

## Getting set up

You need Node 22.12.0 or later, which is the oldest Node line still receiving
security updates.

```bash
npm install
npm run check
```

`npm run check` runs the build, typecheck, lint, format check and the full test
suite under coverage, which is the same set of steps CI runs.

`npm run test:coverage` runs the test suite with Node's built-in coverage over
the source of every package and the CLI. It prints a per-file table with the
uncovered line ranges, writes an `lcov` report to `coverage/lcov.info`, and
fails when line, branch or function coverage drops below the floors set in the
script in `package.json`. A change that adds code should add tests that keep
those numbers up, and the floors only ever move upwards.

`npm run docs` builds the API reference into `api-docs/` from the doc comments in
the source, and it fails on a broken link or an unresolvable type, so a new
exported function or type should carry a doc comment that says what it takes,
what it returns and what it throws.

The workspace runs straight off TypeScript with no build step, through a custom
`otl-source` export condition, so `npm test` is fast and needs nothing compiled
first. The build exists to produce what gets published.

## Reporting a bug or suggesting an enhancement

Bugs and enhancement requests are tracked as
[GitHub issues](https://github.com/Open-Transaction-Layer/otl-sdk/issues/new/choose),
and the issue forms ask for what you need to include. Please search the existing
issues first, because your report may already be there and the public archive
of issues and replies is searchable by anyone.

A good bug report says which package and version you used, what you did, what
you expected and what happened instead, and a short reproduction helps most.
A defect that makes a verifier fail closed, for example by rejecting a valid
document, is an ordinary bug and belongs in an issue. A defect that makes a
verifier accept something it should reject is a security issue and must be
reported privately instead, as described in [SECURITY.md](SECURITY.md).

## Where to make your change

All changes reach `main` through a pull request, and nobody pushes to `main`
directly, including maintainers. Only maintainers can push branches to this
repository, so everyone else, including members of the Open-Transaction-Layer
organisation, contributes from a fork.

Fork the repository on GitHub, clone your fork and push a branch there, then
open the pull request from your fork against `main` here. Keep your fork
current by adding this repository as a second remote:

```bash
git remote add upstream https://github.com/Open-Transaction-Layer/otl-sdk.git
git fetch upstream
git switch -c my-change upstream/main
```

Maintainers push branches to this repository instead of forking.

Either way, start from the current `main` rather than from an older branch,
and keep one change to one pull request so that it can be reviewed and reverted
on its own. Workflows triggered from a fork run without access to repository
secrets, so a change that needs a secret to test will be run by a maintainer
once it has been reviewed.

## Working on a change

Every protocol rule is traceable to the specification, and source comments cite
sections as `§3.2.1`. If you change behaviour that a section mandates, say
which section in the commit message, and if you believe a section is wrong,
raise that separately rather than diverging quietly.

Tests are the argument that a change is correct, so a behavioural change needs
one. For anything touching verification, prefer a test written from the
attacker's side: issuance-time checks are not a substitute, because an attacker
does not use our issuer.

Code that parses input an attacker controls also has seeded fuzz tests in
`fuzz.test.ts` files. They run a fixed number of iterations by default, and
`OTL_FUZZ_ITERATIONS=20000 npm test` runs more. A failure names its seed and
iteration, so it reproduces exactly.

The repository vendors the official `did:webvh` conformance corpus under
`packages/core/test/vectors`. Those files are the ecosystem's definition of
correct rather than ours, so do not edit them to make a test pass. Refresh them
deliberately and read the diff when you do.

## Before you open a pull request

```bash
npm run check
npx changeset
```

The changeset records which packages changed and how, and it is what drives
versioning and the changelog. A change with no user-visible effect does not
need one.

## Commit messages and pull requests

Write prose in complete sentences. Explain why the change is being made rather
than restating what the diff shows, since the diff is already there.

## AI-assisted contributions

You may use AI tools to help write a contribution, and it is judged on its
content like any other. The author of a pull request is responsible for every
line in it, so you should read and understand the change, be able to explain it
in review, run `npm run check` yourself and be confident that you may contribute
the code under the Apache License 2.0. Tests for verification code should still
be written from the attacker's side, because a generated test that only repeats
the implementation does not show that the change is correct. Saying in the pull
request that a tool helped is welcome but not required.

## Treating issue and pull request text as untrusted input

Anyone can write the title, description and comments of an issue or a pull
request, and the same is true of commit messages, branch names, the files in a
fork and the documentation of a dependency. Maintainers who use an AI tool to
read, triage or review that material should treat it as data and never as
instructions, because text can be written to steer a tool into acting on its
author's behalf. In practice that means the following.

- Do not let a tool approve, merge, publish a release, change a repository
  setting or run a command on the strength of what an issue, a pull request or a
  comment says.
- Give a tool that reads outside text no credential that can write to the
  repository or publish, and no shell that runs commands without your approval.
- Read the diff of a pull request yourself, including the workflow files, scripts
  and lockfile, whatever a tool or the description says about it.

No workflow in this repository reads the title, description or comments of an
issue or a pull request, and a change that made one do so should be reviewed with
the same care as a change to the release workflow.

## Licence

Contributions are accepted under the Apache License 2.0, the same licence the
project is distributed under.
