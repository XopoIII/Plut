---
title: Rule packs
description: Share a directory of custom rules and run it with a project's own rules.
---

A rule pack is a directory of Luau rule files with their fixtures. Nothing about it is
special: `[custom] include` adds the directory to the rule set, and the same
`plut rules check` and `plut rules test` commands work on it.

## Layout

```text
my-rules/
  rules/
    no_client_print.luau
    no_client_print.test/
      input.client.luau
      expected.json
    require_allowlist.luau
```

The fixture directory sits next to the rule and has the rule's stem plus `.test`. The
file name sets the run context: `input.client.luau` is client code. `expected.json` is the
sorted list of findings; `plut rules test --update` rewrites it.

## Use a pack

Vendor the pack next to the project and list its rule directory:

```toml
# plut.toml
[custom]
dir = ".plut/rules"
include = ["vendor/my-rules/rules"]
```

A project's own rules and the pack are checked and tested together:

```sh
plut rules check
plut rules test
```

`plut rules check` loads and validates every rule without scanning the project.
`plut rules test` runs each rule against its fixtures and compares them with
`expected.json`.

## Share a pack

A pack is source code: commit the rules, the fixtures and the expected findings. A
consumer reviews it like any other dependency, because a custom rule runs with the
permissions of the user who starts the scan.

Keep the pack's IDs in their own namespace (`C1xx`, `C2xx`, ...) so two packs do not
collide. A duplicate ID is reported and the later file is skipped.
