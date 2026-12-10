---
title: "A security gate for Roblox CI with GitHub Actions and SARIF"
date: 2026-12-10
excerpt: "Run Plut on every pull request, fail at the deny level, and upload SARIF so the finding appears on the changed line in code scanning."
description: "Run Plut on every pull request, fail at the deny level, and upload SARIF so the finding appears on the changed line in code scanning."
tags:
  - ci
  - github actions
authors:
  - xopoiii
---

A security scan that runs only when someone remembers is a report, not a gate. The useful
version runs on the pull request that changes the handler.

Plut ships a composite action and a SARIF output. The action is the shortest path to a gate;
the direct binary is the path when you also want code scanning.

## The action

```yaml
name: Plut

on:
  pull_request:

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7.0.1
      - uses: XopoIII/Plut@v2.16.1
        with:
          path: .
          args: --deny error
```

The step fails when a finding is at or above the deny level. The default is `warning`;
`--deny error` lets warnings pass while errors fail. Pin the release tag in `uses` and in the
`version` input for reproducibility.

The action installs only `plut`. If the project has custom rules, install the runtime in the
job as well; otherwise the built-in scan runs and the custom rules are skipped with a note.

## SARIF and code scanning

To upload the findings, run the binary and write a SARIF file:

```yaml
name: Plut SARIF

on:
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7.0.1

      - name: Scan
        run: |
          curl -fsSL \
            https://github.com/XopoIII/Plut/releases/latest/download/plut-x86_64-unknown-linux-gnu.tar.gz \
            | tar -xz
          ./plut --format sarif . > plut.sarif

      - uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: plut.sarif
```

The SARIF file carries the rule id, level, message, location, confidence, optional CWE and
the help URL. Code scanning shows the rule name and the catalog link instead of a bare `GB101`.

## Adopt it on a legacy project

A first run on an old game can be noisy. Write a baseline, commit it, and fail only on new
findings:

```sh
plut . --write-baseline
plut . --baseline plut-baseline.json
```

The baseline records the finding's fingerprint. A finding that moves because of unrelated
edits should still match; the [output guide](/Plut/getting-started/output/) describes the
format. Review the baseline when a rule changes, not on every pull request.

## Keep the gate honest

- Run on `pull_request`, not only on `main`.
- Pin the release; a floating `latest` can change the gate without a code change.
- Keep the baseline small. A baseline that hides everything is not a gate.
- Use `--deny error` for a first adoption, then tighten to warnings for the rules the team
  has reviewed.
- Keep the SARIF upload optional: the scan should still fail the job if the upload service
  is unavailable.

The [GitHub Action guide](/Plut/guides/github-action/) lists every input, and the
[output guide](/Plut/getting-started/output/) shows the SARIF shape. For the rule set, start
with the [trust boundary](/Plut/rules/) and add the opt-in rules as the team reviews them.
