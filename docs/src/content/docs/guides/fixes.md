---
title: Fix suggestions
description: See the machine-readable edits attached to findings, and apply only the safe ones.
---

A finding can carry a machine-readable patch. `--fix` prints it without changing the
files; `--fix-write` applies the safe edits.

```sh
# show the patches
plut --fix

# apply only the safe edits
plut --fix --fix-write

# also allow mechanical migrations such as wait -> task.wait
plut --fix --fix-write --allow-migration
```

## Safety levels

| Level | Applied by `--fix-write` | Meaning |
| --- | --- | --- |
| `safe` | yes | No behaviour change by construction. |
| `migration` | only with `--allow-migration` | A mechanical API migration. |
| `review` | never | A patch that needs a human or an agent to read the diff. |

`GB110` currently ships a `review` patch: it inserts a `NaN`/infinity guard at the start of
the handler. It is deliberately not applied automatically, because the guard changes the
handler control flow and the reviewer has to decide whether the bound is correct.

## Preconditions

Before writing, Plut checks that:

- the file content still matches the source hash recorded by the analysis;
- the file is still valid UTF-8;
- every edit starts and ends on a character boundary;
- the edits do not overlap;
- the result still parses.

A file whose content changed since the scan is skipped with a message to re-run the scan.
Any other file that fails a check is also left untouched and reported as skipped. A file
is written through a temporary file and renamed into place.
