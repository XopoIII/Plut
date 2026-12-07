---
title: Analyze compiled output (roblox-ts, Haxe)
description: Run Plut on the Luau that roblox-ts or Haxe for Roblox emit.
---

roblox-ts and Haxe for Roblox compile to Luau. Plut analyzes the compiled output
unchanged: the parser reads it like any other Luau file, and the run context comes from
the `.server.luau` / `.client.luau` suffixes or from the Rojo project that maps `out/`.

No TypeScript or Haxe source is needed. Point Plut at the build output:

```sh
plut out
plut .            # when default.project.json maps out/
```

## Context resolution

roblox-ts writes `src/server/*.server.ts` to `out/server/*.server.luau`, and the same for
`client` and `shared`. With a Rojo project in the directory, Plut maps `out/server` to
`ServerScriptService` and runs the server rules there.

`plut --print-context` shows what it decided. In the example below the Rojo binary is not
installed, so Plut reads `default.project.json` directly and still resolves both files:

```
client  out/client/shop.client.luau  StarterPlayer/StarterPlayerScripts/shop
server  out/server/shop.server.luau  ServerScriptService/shop
```

## Example

[`examples/roblox-ts-shop`](https://github.com/XopoIII/Plut/tree/main/examples/roblox-ts-shop)
is a compiled roblox-ts project with one vulnerable and one safe remote handler:

```sh
plut examples/roblox-ts-shop
```

The vulnerable handler fires `GB101`, the safe one next to it is quiet.

## Haxe

Haxe for Roblox output is analyzed the same way.
[`examples/haxe-shop`](https://github.com/XopoIII/Plut/tree/main/examples/haxe-shop) is
compiled with `roblox-hx` 1.3.0 and fires `GB101`.

Two limits come from the generated code, not from Plut:

- The roblox-hx externs type `RemoteEvent.OnServerEvent` as
  `(player, Rest<Dynamic>) -> Void`, and the Lua target emits the rest parameter as
  `...` while still reading it by name:

  ```lua
  remote.OnServerEvent:Connect((function(player, ...)
  	local price = arguments[2];
  	coins.Value = coins.Value - price;
  end));
  ```

  `arguments` is not defined, so no client value reaches the sink. Cast the signal to a
  fixed arity in the Haxe source and the output has ordinary named parameters:

  ```haxe
  (cast remote.onServerEvent : rblx.RBXScriptSignal<(player:Player, itemId:String, price:Int) -> Void>)
  	.connect(function(player, itemId, price) { ... });
  ```

  The cast can sit on a local instead; a `Connect` on a local that holds
  `Remote.OnServerEvent` is followed.

## Limits

- Rules run on the compiled Luau, so a finding points at generated code, not at the
  TypeScript line. The generated names (`TS.import`, `RuntimeLib`) are why the message
  often mentions a local such as `cost` rather than the original parameter.
- `node_modules/` and `include/` are ignored or analyzed as shared code; neither is where
  your game logic lives.
- A rule set for TypeScript sources directly would be a separate frontend and does not
  exist today.
