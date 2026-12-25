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

### Callback position and player parameter

Two optional selectors describe a wrapper that does not follow the default shape:

```toml
[taint]
# The callback is argument 1, not the last argument.
handlers = ["Net.Register:callback:1"]

# The callback has no player parameter: every parameter is client-controlled.
handlers = ["Net.Register:player:0"]

# Combined: callback is argument 1, and the callback has no player parameter.
handlers = ["Net.Register:callback:1:player:0"]

# The callback's second parameter is the player; every other parameter is client data.
handlers = ["Net.Register:player:2"]
```

`callback:N` is one-based and defaults to the last argument. `player:N` is one-based and
defaults to `1`; `player:0` means the callback has no player parameter. The selectors can
be written in either order.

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

- The callback argument and the player parameter are described by `:callback:N` and
  `:player:N`. A wrapper that computes the callback dynamically (a lookup table, a string
  name) or registers it from inside another function call still needs a custom rule.
- `[taint] handlers` adds a registration call; it does not remove the built-in shapes.
- The wrapper module's own body is not needed to recognize the handler. Its internal
  `Connect` call is still analyzed as ordinary server code.
