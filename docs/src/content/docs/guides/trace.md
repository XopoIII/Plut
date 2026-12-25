---
title: Trace
description: Explain why a rule is quiet, without guessing.
---

`plut trace` prints what the taint engine sees: the remote handlers, the parameters
that are client-controlled, every call that passes one of them, and the sanitizers that
are present. It is the tool for answering "why is this finding missing?".

```sh
plut trace .
plut trace ../BlinkBlox
plut trace --stats .
plut trace --models .   # the effective [taint] model, then exit
```

Example output:

```text
ServerScriptService/Shop.server.luau [server]
  handler at 3:2 params: player, amount
    call DataStore.SetAsync at 5:2 [sink] [yield]
      arg 0: "key" taint=Clean tags=Tags(0) sanitizers=n/a
      arg 1: amount taint=Tainted tags=Tags(31) sanitizers=TypeNumber
```

The last line is the explanation: `amount` is tainted, but it only has a `TypeNumber`
check. `GB110` needs `NotNan` and `Finite` as well, so the rule stays quiet. A
`if coins.Value >= price then` condition is business logic, not a validation; the guard
mask only treats type, nil, length and literal-bound checks as sanitizers.

## What it prints

- **handlers**: the body's parameter list, including the player parameter.
- **handler targets**: a dotted name such as `Handlers.onMoney`. A scan resolves it
  through `require`; `trace` only names it, because it walks one file at a time.
- **calls**: the dotted path, `[sink]` for a known authoritative call, `[yield]` for a
  call that can suspend the handler.
- **arguments**: the taint level and tags of every argument that is tainted or has a
  sanitizer, plus the sanitizer names.

## Coverage summary

`--stats` prints one summary instead of the per-handler trace:

```text
trust boundary: 42 handlers, 40 with a client argument, 17 with a tainted argument, 9 reaching a modeled sink
coverage: 9/42 (21.4%)
```

The first number is the denominator: every server handler found in the project. A handler
"reaches a modeled sink" when a tainted argument or receiver reaches a call the engine
treats as authoritative. The count follows the project call graph: a handler that
forwards to a module is counted when the module reaches a modeled sink. A handler with
`...` counts as having a client argument whether it reads the values directly or through
`select(n, ...)`; when handlers were found and none has a modeled client argument,
`--stats` prints a warning because zero findings would not mean the handlers are clean.

The built-in sink list is small. Extend it in `plut.toml` for a project's own service
methods:

```toml
[trace]
sinks = ["Asked.route", "Services.handle"]
```

An entry matches the full call path, the method name, or the path alone. The command
reads the project's `plut.toml`, or the file passed with `--config`; `plut trace --stats
--config path/to/plut.toml .`.

## Standalone runtimes

For a `luneblox` or `lute` target, `trace` first prints the runtime's source and sink
tables:

```text
semantics luneblox
  sources: process.args, process.env
  source calls: fs.readFile, fs.readDir, fs.metadata, net.request, serde.decode, serde.decompress, stdio.readLine, stdio.readToEnd
  serve callbacks: net.serve, net.http.serve
  command sinks: process.exec, process.create
  path sinks: fs.readFile, fs.writeFile, fs.writeDir, fs.removeFile, fs.removeDir, fs.move, fs.copy, fs.readDir, fs.metadata, fs.isFile, fs.isDir
  url sinks: net.request, net.socket, net.http.request, net.ws.connect, net.tcp.connect
  log sinks: print, stdio.write, stdio.ewrite
```

That block is the exact table the rules use. If a call is not listed, no standalone rule
can report it. The rest of the trace is unchanged; standalone files have no Roblox remote
handlers, so there is usually nothing else to print.

The trace reads the same project model as a scan. It does not run the rules and does not
report findings, so it is safe to run on a legacy project without changing the output of
CI.
