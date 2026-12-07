# roblox-ts shop

A roblox-ts project, compiled with `npx rbxtsc`, to show that Plut analyzes the Luau
that roblox-ts emits without any changes. The shipped `out/` tree is the compiled
output, so the example runs without Node installed.

```sh
plut examples/roblox-ts-shop
```

Expected output:

```
warning[GB101] out/server/shop.server.luau:17:2
  the client value 'cost' reaches the write at .Value
  help: A client can send any value here. Decide the amount, the price or the result on the server, and use the value only as a request.
```

The safe handler next to it is quiet: it looks the price up on the server and checks
the balance before writing.

## Regenerate the output

`node_modules/` and `include/` are generated, not committed. The Rojo project maps
them because `rbxtsc` needs them; Plut falls back to reading the project file when
Rojo is not installed, so the scan works without them.

```sh
npm install
npx rbxtsc
```

`rbxtsc` writes `out/server/shop.server.luau` and `out/client/shop.client.luau`.
Commit those two files when the TypeScript source changes.

## Haxe

Haxe for Roblox output is read the same way, with a workaround for the current
toolchain: the Lua target names a `Rest` parameter `...` but reads it by name, so the
signal is cast to a fixed arity in the Haxe source. See
[`examples/haxe-shop`](https://github.com/XopoIII/Plut/tree/main/examples/haxe-shop)
and the [compiled output guide](https://github.com/XopoIII/Plut/blob/main/docs/src/content/docs/guides/compiled-output.md).
