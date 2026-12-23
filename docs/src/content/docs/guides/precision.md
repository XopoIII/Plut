---
title: "Precision"
description: Per-rule precision from reviewed findings, with a Wilson interval.
---

`plut precision` turns a file of reviewed findings into a per-rule table with checked and
confirmed counts, a point estimate and a Wilson 95% interval. A claim about precision then
carries its sample size instead of resting on one happy case.

Plut can count its findings on its own. Deciding whether one is real needs a person.
`plut precision` turns a file of reviewed findings into a per-rule table with a Wilson
95% interval, so a precision claim always carries its sample size.

## Label file

One reviewed finding per line, tab-separated. The first field is the rule, the second is
the verdict, and the rest of the line is a note that is not read.

```text
GB101	tp	Shop.server.luau:12 - price write
GB201	fp	Admin.server.luau:40 - the string is a literal
GB403	?	not reviewed yet
```

- `tp`, `true`, `confirmed`: a reviewer agreed the finding was real.
- `fp`, `false`, `rejected`: a reviewer rejected it.
- `?` or an empty verdict: not reviewed, skipped.
- `#` starts a comment; blank lines are ignored.
- An unknown verdict is a usage error (exit `3`), never silently skipped.

A label file is a review record, not a baseline: it says what a human decided about a
finding, not that the finding should be hidden.

## From the triage file

```sh
plut triage add 685e70fd5b721700 --status accepted-risk --rule GB101 --reason "reviewed"
plut precision --triage plut-triage.json
```

An entry recorded with `--rule` can feed the same table: `accepted-risk` counts as a
confirmed finding and `false-positive` as rejected. Entries without a rule are skipped with
a note, and `--triage` and `--labels` are mutually exclusive. Expiry hides a finding from
the scan; it does not remove a reviewed decision from precision.

## Report

```sh
plut precision --labels precision.tsv
plut precision --labels precision.tsv --format markdown
plut precision --labels precision.tsv --format json --min-checked 10
```

The table is sorted by rule ID and shows the checked and confirmed counts next to the
point estimate and the interval. `--min-checked` hides rules with a smaller sample,
because 100% precision on one finding is not a result.

The interval is the Wilson score interval at 95%: it stays inside `0..=1` for the small
samples a security corpus usually has, where the normal approximation does not.

## Mutation checks and the recall boundary

The reviewed labels measure precision on what the analyzer reported. The paired mutation
tests (`cargo nextest run -p plut-rules --test mutation`) check the other direction on
small fixtures: removing a guard or a filter must make the rule fire. The weekly
`cargo-mutants` job mutates `plut-taint` and reports surviving mutants; it is a signal for
missing tests, not a promise that the analyzer catches every vulnerable shape. Passing
either check is not a proof of recall.
