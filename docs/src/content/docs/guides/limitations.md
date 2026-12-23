---
title: Known limitations
description: What Plut does not model yet, and where a quiet run is not a clean bill of health.
---

Plut is precision-first: it stays quiet when it cannot prove a path. This page lists the
places where that choice is visible, so a quiet run is read as "nothing proved", not
"nothing wrong".

## Opt-in rules are experimental

A rule that is off by default is explicitly experimental: it may gain or lose a sink, a
message or a default in a minor release. `PLUT_ALL_RULES=1 plut .` turns every rule on for
measurement, and `plut --list-rules` shows the current default of each one.

An opt-in rule becomes default-on only after it has been measured on real projects. See
[Stability and versioning](/Plut/guides/stability/) for the promise attached to each rule
class.

## Studio sessions

`plut studio` talks to the MCP server built into Roblox Studio. In that mode:

- custom rules from `.plut/rules/` do not run;
- the baseline and `--fix` are not applied;
- `GB902` and `GB116` stay quiet because they need `.blink` definitions, and `GB905` and
  `GB906` stay quiet because they need a package manifest, both of which live in the
  repository rather than in the place;
- a place in play mode is analyzed from the `Server` datamodel merged with the `Client`
  datamodel, and `script_read` still reads the saved place.

See the [Studio guide](/Plut/guides/studio/).

## Place files

`plut place` reads `.rbxl`, `.rbxlx`, `.rbxm` and `.rbxmx` files.

- A place that stores bytecode or strips `Source` gives nothing to analyze; the count is
  reported instead of being treated as clean.
- A `Script` in an unrecognized container with a missing or `Legacy` `RunContext` stays
  unknown rather than being guessed.
- `.blink` definitions, package manifests and custom rules are not inside the place, so
  the rules that need them stay quiet.
- Disabled scripts are skipped with a count in the log.

See the [Place files guide](/Plut/guides/place/).

## Custom rules

Custom rules are Luau files run by an external runtime, `luneblox` by default. A project
without that runtime still scans: the custom rules are skipped with a note, not treated as
a failure. Their IDs belong to the project, so the stability promises for built-in `GB`
IDs do not apply.

The CI matrix builds and tests the workspace on Linux, macOS and Windows, but installs the
runtime only on Linux. Custom rules are therefore exercised for real on Linux first; a
runtime-specific difference on another platform may go unnoticed.

## Editors and agents

- The LSP server publishes file-level diagnostics for the open, unsaved buffer, and runs
  the project analysis on initialize and on save. The project scan reads files on disk, so
  an unsaved buffer is not covered by the cross-module rules until it is saved.
- The MCP server exposes two tools, `plut_scan` and `plut_metrics`. It is a deterministic
  analyzer, not a model: it reports what the rules decided.

See [Coding agents](/Plut/guides/coding-agents/).

## Plain Luau trees

Run context comes from filename suffixes (`.server.luau`, `.client.luau`) by default. Use
`--contexts paths` to also recognize `ServerScriptService`, `src/server`, `src/client` and
`src/shared`. A plain tree also defaults to the `bare` target, so pass `--target roblox`
(or `--target luneblox` / `lute`) when the project is a Roblox project without a Rojo
project file.

## Table storage

Field-sensitive table facts are local to one handler and its callees. A value stored
below a dynamic key is kept as a conservative element fact for the container, so writing
one tainted value and reading a clean sibling through a literal field stays quiet, but a
read through a non-literal key sees the container's element taint. A value stored in one
module and read back in another keeps the coarse container taint, not the exact field.

## What Plut is not

It is not a formatter, a style linter or a type checker. `stylua` formats, `selene` lints
style, `luau-lsp` checks types. Plut analyzes the trust boundary statically: it does not run
the game and does not prove that a reported path is reachable at runtime.
