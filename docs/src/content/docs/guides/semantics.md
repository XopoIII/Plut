---
title: "Runtime semantics"
description: "How Plut decides what is a source, a sink and a sanitizer for each runtime."
---

Plut follows values from a source to a sink. The rule catalog decides which pairs matter
for each runtime; the analysis itself is the same.

## Sources and sinks are per argument

A function can be both a source and a sink:

- `fs.readFile(path)` is a **sink** for `path` and a **source** for the returned text.
- `net.request(url)` is a **sink** for `url` and a **source** for the response body.
- `net.serve(port, callback)` is a **source** for the callback's request parameter.

Plut models this per argument and per result. A finding points at the call that reached
the sink, not at the function definition.

## Built-in semantics

| Runtime | Target | Module specifiers | Rules |
| --- | --- | --- | --- |
| Roblox | `roblox` | Roblox APIs | `GB` trust-boundary rules |
| LuneBlox | `luneblox` | `@lune/...` | `LNB001`–`LNB005` |
| Lute | `lute` | `@std/...`, `@lute/...` | `LT001`–`LT005` |
| Portable Luau | `bare` | none | runtime-agnostic `GB` rules |

### LuneBlox

Sources: `process.args`, `process.env`, `stdio.readLine`, `stdio.readToEnd`,
`fs.readFile`, `fs.readDir`, `fs.metadata`, `net.request`, `serde.decode`,
`serde.decompress`, and the request parameter of `net.serve` / `net.http.serve`.

Command sinks: `process.exec`, `process.create`.
Path sinks: the first argument of the `fs` functions listed in
[LNB002](/Plut/rules/lnb002/).
URL sinks: `net.request`, `net.socket`, `net.http.request`, `net.ws.connect`,
`net.tcp.connect`.
Console sinks: `print`, `stdio.write`, `stdio.ewrite`.

### Lute

Sources: `process.args`, `process.env`, `io.input`, `fs.readFileToString`, `net.request`,
`net.websocket`, `json.deserialize`.

Command sinks: `process.run`, `process.system`.
Path sinks: the `@std/fs` functions listed in [LT002](/Plut/rules/lt002/).
URL sinks: `net.request`, `net.websocket`.
Console sinks: `print`, `io.write`, `io.ewrite`.

### Roblox

Roblox semantics live in the existing trust-boundary rules: remote handler parameters,
client-owned instances, client-selected children and the server state they reach. Start
with [GB101](/Plut/rules/gb101/) and the other `GB1xx` pages.

## Module aliases

A module is usually bound to its own name, but aliases work:

```lua
local f = require("@std/fs")
local process = require("@lute/process")

f.readFileToString(process.args[1]) -- LT002
```

The resolver maps `@lune/...` only for LuneBlox and `@std/...`/`@lute/...` only for Lute.
A module from another runtime is not resolved.

## Overriding semantics

The built-in tables can be extended per runtime. Entries are added, not replaced:

```toml
[semantics.lute]
sources = ["request.query"]
source_calls = ["myfs.readAll"]
command_sinks = ["myproc.exec"]
path_sinks = ["myfs.open"]
url_sinks = ["mynet.get"]
log_sinks = ["mylog.write"]
sanitizers = ["safePath"]
```

The same keys exist under `[semantics.luneblox]`. A sanitizer clears taint for the call
result:

```lua
local safe = safePath(process.args[1])
fs.readFileToString(safe) -- quiet when safePath is configured
```

`plut trace` prints the effective table, including overrides.

## Limits of the standalone analysis

- Cross-module summaries: a source in one file does not taint a value in another.
- Custom sanitizers: an explicit check is recognized only when the rule models it.
- Whole-program points-to analysis.

The standalone walk is intraprocedural: a source assigned anywhere in a function seeds
the binding for that function, and a sink that binding reaches is reported. Values
crossing a function boundary are not summarized. The Roblox rules use the project-level
taint engine, which does follow calls across modules; see [GB103](/Plut/rules/gb103/).

## Why a rule was quiet

1. Check the target. `plut --list-rules` prints `TARGETS`; a rule whose targets do not
   intersect `[project] targets` is skipped.
2. Check the context. `plut --print-context` shows the run context of every file.
3. Explain the rule. `plut --explain LNB002` prints its severity, confidence, targets,
   CWE, default and documentation URL.
4. Show the tables. `plut trace .` prints the exact sources and sinks for the target.
5. Run every rule once. `PLUT_ALL_RULES=1 plut .` turns on the opt-in rules.

## Related

- [Configuration](/Plut/getting-started/configuration/) for `model` and `targets`.
- [Rules](/Plut/rules/) for every ID and its false-positive boundary.
- [Analyze plain Luau, LuneBlox and Lute](/Plut/guides/outside-roblox/) for a complete
  project.
