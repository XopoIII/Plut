---
title: "Remote spam: rate limits and the work that comes before them"
date: 2026-12-10
excerpt: "Roblox queues excess reliable remote events instead of dropping them. A flood still becomes server work, so the limit belongs before the expensive call."
description: "Roblox queues excess reliable remote events instead of dropping them. A flood still becomes server work, so the limit belongs before the expensive call."
tags:
  - rate limits
  - availability
authors:
  - xopoiii
---

A remote flood is not a network problem you can ignore. Roblox queues excess reliable
remote events and processes them later; it does not drop them just because the client sent
too many. The server still does the work.

That changes the question from "can the client send this?" to "how much work can one client
cause?"

## The expensive calls

A handler that reaches a DataStore write, an HTTP request, a teleport, a message publish or
an `InvokeClient` can spend a budget the whole server shares. The DataStore quota is per
place, not per player, so one loop can make saves fail for everyone.

```lua
Remote.OnServerEvent:Connect(function(player, amount)
	DataStore:SetAsync("player_" .. player.UserId, amount)
end)
```

```text
warning[GB112] Bank.server.luau:2:2
  the handler calls DataStore:SetAsync without a per-player cooldown; one client can
  repeat it as fast as it sends
```

[GB112](/Plut/rules/gb112/) is opt-in. It looks for a guard clause before the expensive call
whose name contains a cooldown, debounce, throttle or rate-limit shape, or a time check. A
cooldown written after the call does not count.

## A per-player window

```lua
local cooldowns = {}

Remote.OnServerEvent:Connect(function(player, amount)
	if os.clock() - (cooldowns[player] or 0) < 1 then return end
	cooldowns[player] = os.clock()

	DataStore:SetAsync("player_" .. player.UserId, amount)
end)
```

The window is per player, so one client cannot spend another player's budget. Clean the
table on `PlayerRemoving` in a long session, or use an attribute on the player.

A cooldown is a load guard, not a correctness guard. For a purchase or a reward, the
operation still needs an idempotent receipt check; [GB309](/Plut/rules/gb309/) covers the
`ProcessReceipt` shape.

## The payload is work too

A large string or a deeply nested table costs serialization time before it reaches the
expensive call. Bound the payload as well:

```lua
if utf8.len(name) == nil or #name > 64 then return end
```

[GB114](/Plut/rules/gb114/) reports a client string or table that reaches a sink without a
length and shape check. For a BlinkBlox IDL, [GB910](/Plut/rules/gb910/) reports a client
event that declares no `Rate` at all.

## What the limit does not fix

A rate limit does not validate the value. A client can send one perfectly timed, completely
invalid request per second. Keep the two checks separate:

- **Rate:** how often the handler may do the work.
- **Validation:** whether the request is allowed to do it at all.

The official [Remote events and callbacks](https://create.roblox.com/docs/scripting/events/remote)
page describes the throttling and queue behaviour. The [rule catalog](/Plut/rules/) lists
the rate and payload checks, and the [configuration guide](/Plut/getting-started/configuration/)
shows how to enable opt-in rules for a review.
