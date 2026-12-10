---
title: "Static analysis for Roblox: what a linter cannot see"
date: 2026-12-10
excerpt: "selene lints style, luau-lsp checks types, and neither follows a remote argument to a DataStore write. That gap is what a taint analyzer is for."
description: "selene lints style, luau-lsp checks types, and neither follows a remote argument to a DataStore write. That gap is what a taint analyzer is for."
tags:
  - tooling
  - static analysis
authors:
  - xopoiii
---

Roblox projects already have good tools. `stylua` formats, `selene` lints style, `luau-lsp`
checks types. None of them is built to answer the question "did this value come from the
client, and where does it end up?"

That is a data-flow question, and it is the gap Plut fills.

## What each tool owns

- **`stylua`** formats. It does not read semantics.
- **`selene`** is a linter. It checks style and standard-library usage; it is not a
  cross-file taint engine.
- **`luau-lsp`** is a language server. It checks types, completions and definitions; a
  correctly typed `number` from a remote is still attacker-controlled.
- **Plut** follows a value from a client entry point to a server sink, across locals,
  functions and required modules.

The tools compose. A project can run all four and get different answers from each. The
[comparison page](/Plut/guides/comparison/) has the full table with the boundary each one
owns.

## The shape a linter misses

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
	player.Inventory[itemId] = true
end
```

`price` is a `number`, so a type checker is satisfied. The handler is in another module, so a
single-file style lint sees nothing. Plut follows the argument into the required module and
reports the write:

```text
warning[GB103] ServerScriptService/Handlers.luau:4:2
  the client value 'price' reaches the write at .Value through Handler.buy
```

See [GB103](/Plut/rules/gb103/) for the cross-module rule and [GB101](/Plut/rules/gb101/)
for the same-file case.

## Why precision is the hard part

A taint engine that reports every `number` is useless. The useful version knows that
`Catalog[itemId]` is a server lookup, that `math.clamp` bounds a value, that a `typeof` check
changes the path, and that a guard clause that returns is not the same as an `if` that
continues.

Plut documents those boundaries per rule. The [precision guide](/Plut/guides/precision/)
turns reviewed findings into a per-rule table with a Wilson interval, so a precision claim
carries its sample size. The [known limitations](/Plut/guides/limitations/) page lists the
shapes the analyzer deliberately leaves alone.

## What to run in practice

```sh
stylua --check .
selene .
luau-lsp analyze .
plut .
```

The first three keep the code readable and typed. The last one asks the security question.
In CI, the [GitHub Action](/Plut/guides/github-action/) runs Plut on the pull request, and
`--format sarif` puts the findings in code scanning.

## What static analysis cannot do

It cannot prove a runtime exploit, see a live server or decide whether a feature's trust
model is correct. It can show the path a reviewer should read. A quiet run is a good
signal, not a proof.

The [rule catalog](/Plut/rules/) is the reference for what each rule reports, and the
[quick start](/Plut/getting-started/quick-start/) shows the first scan on a two-file shop.
