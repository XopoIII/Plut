---
title: "Remote wrappers"
description: "How Plut recognizes a networking module that registers OnServerEvent handlers for you, and how to describe the cases it cannot infer."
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

Plut recognizes this wrapper automatically. During the project scan it inspects exported
module functions and finds a parameter passed into `OnServerEvent:Connect`,
`OnServerEvent:Once` or `OnServerInvoke =`, directly or through a simple forwarding
closure. Calls to that wrapper's callback argument then seed the callback as a remote
handler, with the same shape the wrapper gives it:

- the callback argument position is inferred from the wrapper signature;
- a direct `Connect(callback)` means the callback's first parameter is the player;
- a local forwarder function or expression passed to `Connect` is followed, and
  `local handler = callback` aliases are resolved;
- in `Connect(function(player, ...) callback(player, ...) end)` the argument that receives
  the inner player becomes the player position, and the forwarded `...` keeps the callback
  shape the same as a direct `Connect(callback)`; the callback's own named parameters are
  what the handler rules use;
- forwarding through `task.spawn(callback, ...)`, `task.defer(callback, ...)`,
  `task.delay(seconds, callback, ...)` or `pcall(callback, ...)` is inferred the same way,
  with the player position counted from the callback's arguments;
- in `Connect(function(player, ...) callback(price) end)` the callback has no player
  parameter, so every parameter is client-controlled.

There is no configuration needed for that shape. `[taint] handlers` remains the explicit
fallback and override for wrappers whose flow cannot be inferred, and for naming a handler
call that lives in code Plut does not follow as a wrapper. The wrapper feeds every
handler-based rule, including `GB101`, `GB103`, `GB105`, `GB107`, `GB109`, `GB110`,
`GB111`, `GB112`, `GB113`, `GB114`, `GB118`, `GB119`, `GB120`, `GB905` and `GB906`.

## Explicit fallback

If a wrapper is dynamic, or inference cannot prove its shape, declare its dotted call path
in `plut.toml`:

```toml
[taint]
handlers = ["Net.Register"]
```

The last argument is the callback, its first parameter is the player, and every later
parameter is client-controlled. The callback can be a function literal, a named function
in the same file, or a function on a required module such as `Handlers.onValue`. An
explicit entry takes precedence over an inferred wrapper with the same call path.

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

A selector matches the full dotted path (`Net.Register`), the first segment (`Net`) or the
last segment (`Register`), case-insensitively. Prefer the full dotted path so an unrelated
method named `Register` does not become a handler.

## Check what Plut sees

```sh
plut trace .
plut trace --models
```

`plut trace .` prints the handlers it sees, including inferred wrapper handlers and
configured targets, and `plut trace --models` prints the effective model:

```text
taint model
  handlers: Net.Register
```

If an inferred wrapper does not show up as a handler, check the call path and the argument
order, or add it to `[taint] handlers`.

## Limits

- Automatic inference covers direct parameter registration, a local forwarder or alias,
  and a single forwarding closure whose player argument is clear, including forwarding
  `...` after the player and forwarding through the known `task.spawn`, `task.defer`,
  `task.delay` and `pcall` calls. A wrapper that looks up the callback by string, stores it
  in a table and registers it elsewhere, re-exports another module, aliases the event
  through a local before `Connect`, or passes the callback through an unknown helper or
  scheduler needs `[taint] handlers` or a custom rule.
- `[taint] handlers` adds a registration call; it does not remove the built-in shapes.
- The wrapper module's own body is not needed to recognize the handler. Its internal
  `Connect` call is still analyzed as ordinary server code.
