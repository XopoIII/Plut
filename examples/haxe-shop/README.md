# Haxe shop

A roblox-hx project, compiled with `roblox-hx compile`, to show that Plut analyzes
Haxe for Roblox output. The shipped `out/` tree is the compiled output, so the example
runs without Haxe installed.

```sh
plut examples/haxe-shop
```

Expected output:

```
warning[GB101] out/server/Server.lua:26:3
  the client value 'price' reaches the write at .Value
  help: A client can send any value here. Decide the amount, the price or the result on the server, and use the value only as a request.
```

## The cast

The roblox-hx externs type `RemoteEvent.OnServerEvent` as `(player, Rest<Dynamic>) -> Void`.
The Lua target emits a rest parameter as `...` but keeps reading it by name, so the
compiled handler references an undefined `arguments` and no client value reaches the
sink. Casting the signal to a fixed arity gives the generated Lua ordinary named
parameters:

```haxe
(cast remote.onServerEvent : rblx.RBXScriptSignal<(player:Player, itemId:String, price:Int) -> Void>)
	.connect(function(player, itemId, price) { ... });
```

Aliasing the signal first (`var signal = remote.onServerEvent; signal.connect(...)`) is
followed too; the cast can be inline or on the local.

## Regenerate the output

The toolchain moves fast and is not pinned. This output came from Haxe 4.3.7,
`roblox-hx` 1.3.0, `reflaxe.lua` from git and the `patched` branch of
[Davvex87/reflaxe](https://github.com/Davvex87/reflaxe). Follow the roblox-hx README for
the current setup, then:

```sh
roblox-hx compile
```

`out/shared/` is the generated Haxe runtime: it is not game logic and it is where the
opt-in rules produce noise.
