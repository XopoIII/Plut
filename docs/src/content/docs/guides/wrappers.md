---
title: "Remote wrappers"
description: "Teach Plut about a networking module that registers OnServerEvent handlers for you."
---

A project often connects remotes through a wrapper module instead of calling
`OnServerEvent:Connect` at the call site:

```lua
-- Net.luau
local Net = {}
function Net.register(name, callback)
	Remotes[name].OnServerEvent:Connect(callback)
end
return Net
```

```lua
-- Shop.server.luau
local Net = require(script.Parent.Net)
Net.register("buy", function(player, price)
	player.leaderstats.Coins.Value -= price
end)
```

Plut sees the direct shapes without any configuration: `OnServerEvent:Connect(...)`,
`OnServerEvent:Once(...)`, `OnServerInvoke = ...`, Blink `.On(...)`, a local alias of
the event, a named handler in the same file, and a named handler in a required module
(`Remote.OnServerEvent:Connect(Handlers.onValue)`).

For a wrapper call, declare its dotted call path in `plut.toml`:

```toml
[taint]
handlers = ["Net.register"]
```

The last argument is the callback, its first parameter is the player, and every later
parameter is client-controlled. The callback can be a function literal, a named function
in the same file, or a function on a required module such as `Handlers.onValue`. The
configured handler feeds every handler-based rule, including `GB101`, `GB103`, `GB105`,
`GB107`, `GB109`, `GB110`, `GB111`, `GB112`, `GB113`, `GB114`, `GB118`, `GB119`, `GB120`,
`GB905` and `GB906`.

A selector matches the full dotted path (`Net.register`), the first segment (`Net`) or the
last segment (`register`), case-insensitively. Prefer the full dotted path so an unrelated
method named `register` does not become a handler.

## Check what Plut sees

```sh
plut trace .
plut trace --models
```

`plut trace .` prints the handler and its parameters, and `plut trace --models` prints the
effective model:

```text
taint model
  handlers: Net.register
```

If the wrapper call does not show up as a handler, check the call path and the argument
order.

## Limits

- The callback has to be the last argument and the player has to be its first parameter.
  A wrapper that puts the callback elsewhere or hides the player in a closure is not
  modelled and needs a custom rule.
- `[taint] handlers` adds a registration call; it does not remove the built-in shapes.
- The wrapper module's own body is not needed to recognize the handler. Its internal
  `Connect` call is still analyzed as ordinary server code.
