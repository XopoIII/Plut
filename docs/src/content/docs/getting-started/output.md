---
title: Output
description: Human, JSON, SARIF, Markdown, a prompt, SVG and the baseline.
---

## Human

```sh
plut .
```

The default. One block per finding: rule, path, line, column, message and a one-sentence
fix. When a rule can prove the path a client value took, a compact `trace:` block shows the
source parameter, the calls it crossed and the sink. The last line is the file count and
the tally.

Colour is automatic: a terminal gets it, a pipe or a log file does not. `NO_COLOR` turns it
off and `CLICOLOR_FORCE` turns it on; the Windows console is adapted to natively, including
consoles without ANSI support. The text is identical either way, so a captured run matches
what the terminal shows.

## JSON

```sh
plut --format json
```

A versioned document with `schema`, `files` and `findings`. Schema 2 adds `confidence`,
`cwe`, `namespace` and `targets` to each finding. A finding carries its rule, severity,
confidence, path, line and column, byte span, message and optional help, exploit,
remediation and a `trace`: an array of source-to-sink steps, each with its kind, path,
line, column, byte span and label. The schema version moves whenever a field is removed or
changes meaning; additive fields do not bump it.

Each finding also carries a `fingerprint` when it has one: the stable key that the
baseline, SARIF and the triage file share.

The JSON Schema is published at
[`/Plut/plut.schema.json`](/Plut/plut.schema.json). CI validates the output against it.

## SARIF

```sh
plut --format sarif > plut.sarif
```

SARIF 2.1.0 for GitHub code scanning and any other SARIF consumer. Each result carries the
rule ID, level, message, physical location, confidence, optional CWE, `exploit` and
`remediation`. A finding with a trace also carries `codeFlows`, so code scanning can show
the path from source to sink. `tool.driver.rules` carries the rule name, summary, help URL,
default level and `security-severity`, so code scanning shows the catalog instead of bare
IDs. `--sarif-category <ID>` sets `runs[].automationDetails.id` for a matrix or monorepo.

When `--show-suppressed` or `--show-triaged` is passed with `--format sarif`, hidden
findings stay in the log with a `suppressions` entry (`inSource` for an inline comment,
`external` for triage) and the recorded reason as `justification`. Without those flags the
log carries only the active findings.

## Markdown

```sh
plut --format markdown
```

A compact table for a pull request comment or a GitHub step summary. The summary does not
change the exit code.

## HTML

```sh
plut --format html > plut-report.html
```

A single self-contained HTML report with zero external CDN dependencies: severity summary
cards, live filtering by rule/severity/text, CWE links, exploit vectors, remediation
guidance, and source-to-sink traces. Ideal for sharing a `.rbxl` or repository audit with
a studio team.

## Prompt

```sh
plut --format prompt
```

A Markdown prompt for a coding agent. Each finding carries its location, message, the
source-to-sink path when one is known, exploit scenario, remediation and any
machine-applicable edit as a fenced Luau snippet. Nothing is applied: the agent, or a
person, reviews the edits.

## CI formats

```sh
plut --format gitlab       # GitLab SAST report
plut --format codeclimate  # Code Climate issues, for GitLab Code Quality
plut --format junit        # JUnit XML, one failing case per finding
plut --format sonarqube    # SonarQube generic issues
```

Each carries the rule, severity, path, line and the finding fingerprint, so a CI
dashboard keeps the same issue attached across edits.

## SVG badge

```sh
plut --format badge > plut.svg
```

A static shield for a README: `clean` in green, warnings in yellow, errors in red. Publish
the generated file with the project's own assets; Plut does not host it.

## Baseline

```sh
plut --write-baseline
plut --baseline plut-baseline.json
```

A baseline is a frozen set of findings. Running with it hides those findings and reports
`baselined` in the summary. New findings still fail the run. Use it to adopt Plut on a
project that already has a backlog, then remove entries as they are fixed.

The default `plut-baseline.json` may be absent. A path passed with `--baseline` must exist:
a missing explicit baseline is a usage error (exit `3`), not a silent no-op.

## Triage

```sh
plut --format json    # read a finding's fingerprint
plut triage add 685e70fd5b721700 --status accepted-risk --rule GB101 --reason "reviewed" --expires 2027-01-01
plut triage list
plut --triage plut-triage.json
```

A triage entry records a reviewed decision, where a baseline freezes a backlog. The
`plut-triage.json` file is read automatically when it exists. An entry past its `expires`
date stops hiding its finding, so it comes back for review. `--show-triaged` prints what
was hidden. `plut triage remove <fingerprint>` deletes an entry; `--status false-positive`
records a rejected finding. `--rule <ID>` records the rule for `plut precision --triage`.

## Severity and exit

`--deny` selects the level that fails the run: `info`, `warning` (default) or `error`.
`--min-confidence` hides findings below `low`, `medium` or `high`; the default is `low`.
Exit codes are `0` clean or baselined only, `1` findings at or above the deny level, `2`
internal error, `3` usage error. `--exit-zero` always exits `0` after reporting, for the
first adoption run. `--diff-base REV` keeps only the findings in files changed since a git
revision.

## Suppression comments

A reviewed finding can be suppressed in place:

```lua
loadstring(payload) -- nosec GB201
loadstring(payload) -- plut-ignore GB201
```

`-- plut-ignore-next-line [IDs]` applies to the following line; `-- plut-ignore-file
[IDs]` applies to the whole file. Without IDs, every rule on that line or in that file is
suppressed. A reason may follow the IDs after `--`:

```lua
-- plut-ignore-file GB401 -- the connection lives as long as the script
```

Only a token shaped like a rule ID (`GB401`, `LNB001`, `C001`) names a rule; prose beside it is a
reason. `GB000` is never suppressed. The summary reports the number suppressed, and
`--show-suppressed` prints the suppressed findings.
