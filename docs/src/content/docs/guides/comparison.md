---
title: "Plut, selene and luau-lsp"
description: "A fair comparison of style, types and client-to-server taint, with the boundary each tool owns."
---

`selene` checks style and standard-library usage, `luau-lsp` checks types and editor
features, and Plut follows a client-controlled value to the server state it should never
reach. They answer different questions, and a project can run all three without choosing.
Plut does not replace either tool.

## The questions they answer

| Tool | Question | Sees | Does not see |
| --- | --- | --- | --- |
| `stylua` | Is the code formatted? | Whitespace, line width, quotes | Any semantics |
| `selene` | Is the code idiomatic and free of known standard-library mistakes? | Syntax, standard library, configured lints | A value crossing files to a sink |
| `luau-lsp` | Does the code type-check, and what is this symbol? | Types, definitions, completions, diagnostics | Whether a typed `number` came from the client |
| Plut | Did a client-controlled value reach a trusted server operation? | Run context, taint, required modules, sinks | Formatting, style, type inference, runtime state |

The overlap is smaller than it looks. A file can be perfectly formatted, fully typed and
still let a client choose the price.

## Where Plut differs

### It follows the value, not the file

```lua
-- Shop.server.luau
local Handler = require(script.Parent.Handlers)

Remote.OnServerEvent:Connect(function(player, itemId, price)
	Handler.buy(player, itemId, price)
end)
```

```lua
-- Handlers.luau
function Handlers.buy(player, itemId, price)
	player.leaderstats.Coins.Value -= price
end
```

A style linter sees a formatted call. A type checker sees a `number`. Plut follows the
argument into the required module and reports the write. See
[GB103](/Plut/rules/gb103/) for the cross-module rule.

### It understands run context

A secret in `ServerScriptService` is not the same as a secret in `ReplicatedStorage`. Plut
resolves server, client and shared context from a Rojo sourcemap, a plain tree, a place file
or an open Studio session before it runs a rule. [GB301](/Plut/rules/gb301/) only fires where
the string actually ships.

### It produces a review artifact

Human output, JSON, SARIF 2.1.0, Markdown, an SVG badge and an agent prompt, plus a baseline
for adopting the scan on an old codebase. The [output guide](/Plut/getting-started/output/)
shows each shape.

### It measures precision

A rule page states what the rule reports and what it deliberately ignores. `plut precision`
turns reviewed findings into a per-rule table with a Wilson interval, so a precision claim
carries its sample size. The [precision guide](/Plut/guides/precision/) describes the method.

## What Plut does not do

- It does not format. Use `stylua`.
- It does not lint style or standard-library usage. Use `selene`.
- It does not infer types, rename symbols or power an editor. Use `luau-lsp`.
- It does not run the game, prove an exploit or replace a threat model.
- It does not claim that a quiet run is a secure game. The
  [limitations guide](/Plut/guides/limitations/) is part of the product.

## Run them together

```sh
stylua --check .
selene .
luau-lsp analyze .
plut .
```

Each tool exits non-zero on its own kind of problem. In CI, the
[GitHub Action](/Plut/guides/github-action/) runs Plut on the pull request, and
`--format sarif` puts the findings in code scanning.

## When to reach for Plut

- The project has `RemoteEvent` or `RemoteFunction` handlers that write state.
- A value crosses a module, and a single-file review keeps missing it.
- A legacy codebase needs a baseline before it can adopt a gate.
- A coding agent needs a deterministic finding instead of a model's opinion.

If the question is "is this formatted?", "is this idiomatic?" or "does this type-check?",
the existing tools are the right answer. If the question is "did the client choose this
value?", Plut is the one that looks.
