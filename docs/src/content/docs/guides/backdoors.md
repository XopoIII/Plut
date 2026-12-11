---
title: "Backdoors in free models"
description: "What a Roblox backdoor looks like in Luau, which four Plut rules catch it, and what static analysis cannot see."
---

A Roblox backdoor is code the game did not mean to run: a free model that calls
`loadstring` on a computed string, a `require` of an id assembled at runtime, or a
`getfenv` that hides its payload from every other tool. Plut reports those shapes with four
rules and never flags a readable, reviewable literal.

## The four rules

| Rule | Default | What it reports |
| --- | --- | --- |
| [`GB201`](/Plut/rules/gb201/) | on | `loadstring` called with a string that is not a literal. |
| [`GB202`](/Plut/rules/gb202/) | on | `require` called with an id assembled at runtime. |
| [`GB203`](/Plut/rules/gb203/) | off | `loadstring` handed a literal hidden in `\x` or `\ddd` escapes. |
| [`GB204`](/Plut/rules/gb204/) | off | A call to `getfenv` or `setfenv`. |

`GB203` and `GB204` are off by default because honest code sometimes uses them. Turn them
on for an audit of a model you did not write:

```toml
# plut.toml
[rules]
GB203 = "on"
GB204 = "on"
```

## Run only the backdoor checks

`--ruleset backdoor` is an alias for the `code-execution` family. It narrows the run to
those rules and does not turn an opt-in rule on, so combine it with the configuration
above:

```sh
plut . --ruleset backdoor
```

A finding names the sink and the expression that feeds it:

```lua
local model = workspace.FreeModel
local loader = model:FindFirstChild("Loader")
loader.Disabled = false
loadstring(require(loader))()
```

```text
error[GB201] ServerScriptService/Model.server.luau:4:1
  loadstring is called with a string built at runtime
```

## What it cannot see

- Code that arrives at runtime from an HTTP response or another place and never reaches
  `loadstring` in the source.
- A backdoor hidden in a precompiled script whose `Source` was stripped from the place
  file. `plut place` reports how many scripts had no source instead of calling the run
  clean.
- Malicious behaviour that uses only ordinary APIs: a remote that grants currency, a
  `DataStore` write, a `Kick`. Those are the trust-boundary rules, not these.

A quiet run over a free model means the four shapes above were not found. It is not proof
that the model is safe; the [limitations page](/Plut/guides/limitations/) is part of the
product.

## Audit a model before it ships

1. Put the model in a test place or export it as `.rbxm`.
2. Run `plut . --ruleset backdoor` on the project, or `plut place model.rbxm`.
3. Read every `GB201` and `GB202` finding; a literal id or a `script.Parent` path is fine,
   a computed one is not.
4. Turn on `GB203` and `GB204` for third-party code and read what they report.

The [place files guide](/Plut/guides/place/) covers the formats Plut can read without
Studio or Rojo.
