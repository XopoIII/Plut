---
title: GitHub Action
description: Run Plut in a workflow with the published action.
---

The repository is also a composite action. It downloads the release binary for the runner
and runs the scan.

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
      - uses: XopoIII/Plut@v2.24.0
        with:
          path: .
          args: --format sarif
```

The step fails when the scan finds something at the deny level. Pass `args` for the usual
flags, such as `--baseline plut-baseline.json` or `--deny error`.

| Input | Default | Meaning |
| --- | --- | --- |
| `path` | `.` | Project directory. |
| `args` | empty | Flags passed before the path. |
| `version` | `latest` | Release tag to download. Pin it for reproducibility. |
| `summary` | `false` | Append a Markdown findings table to the GitHub step summary. |

Tags: `luau`, `roblox`, `security`, `static-analysis`, `code-quality`, `client-to-server`.

## Diff mode

Report only the findings in files changed since the pull request's base, so a legacy
project can turn the gate on without a baseline file:

```yaml
      - uses: actions/checkout@v7.0.1
        with:
          fetch-depth: 0
      - uses: XopoIII/Plut@v2.24.0
        with:
          path: .
          args: --diff-base ${{ github.event.pull_request.base.sha }} --format sarif
```

`--diff-base REV` compares the working tree with `REV`, including tracked changes and
untracked files, with paths relative to the project root. `fetch-depth: 0` is needed so the
base commit is in the checkout. `--exit-zero` reports without failing the step, for the
first adoption run.

The action installs `plut` only. If the project has custom rules, install the runtime
in the job as well; otherwise the built-in scan runs and the custom rules are skipped with
a note.

Set `summary: true` to append the Markdown table to `$GITHUB_STEP_SUMMARY`, where it shows
up on the workflow run page.

```yaml
      - run: rokit install
      - uses: XopoIII/Plut@v2.24.0
```
