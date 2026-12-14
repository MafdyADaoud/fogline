# Security Policy

Fogline handles sensitive information about codebases and the people who work on them, so we take security and privacy seriously.

## Supported versions

Fogline is pre-alpha. Only the latest commit on `main` receives security fixes until the first release.

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Report privately through [GitHub Security Advisories](https://github.com/MafdyADaoud/fogline/security/advisories/new). Include:

- what you found and where (file, crate, endpoint or MCP tool),
- steps to reproduce,
- the impact you expect.

We aim to acknowledge reports within 3 working days and to share a fix plan within 10. We will credit you in the advisory unless you prefer otherwise.

## What counts as a security issue here

Beyond the usual (code execution, injection, secret leaks), we treat these as security issues:

- any way to see another person's individual scores, answers or XP without their consent,
- any way source code is stored or sent somewhere when the policy says it must not be,
- prompt injection in diffs, comments or tickets that changes a grade, a gate decision or a score.

## Practices

- `unsafe` code is forbidden across the workspace.
- `cargo audit` and `cargo deny` run in CI on every pull request.
- Dependencies are updated by Dependabot and reviewed by a human.
