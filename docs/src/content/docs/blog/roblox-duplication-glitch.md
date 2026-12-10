---
title: "A Roblox duplication glitch is usually a yield between check and write"
date: 2026-12-10
excerpt: "Two requests can pass the same balance check before the first write lands. The fix is a per-player lock or an atomic update, not a bigger check."
description: "Two requests can pass the same balance check before the first write lands. The fix is a per-player lock or an atomic update, not a bigger check."
tags:
  - concurrency
  - duplication
authors:
  - xopoiii
---

A duplication glitch is often described as a bug in the item system. The shape is usually
smaller: a handler reads state, yields, then writes the same state without a lock.

```lua
local MarketplaceService = game:GetService("MarketplaceService")

Remote.OnServerEvent:Connect(function(player)
	local profile = Profiles[player]
	if profile.Coins < 10 then return end
	MarketplaceService:UserOwnsGamePassAsync(player, 123)
	profile.Coins -= 10
end)
```

The first request reads `profile.Coins`, passes the check and yields on the game-pass call.
The second request arrives before the first write returns. It reads the same balance, passes
the same check, and writes the same state again. Two requests, one balance.

## The platform makes this possible

Roblox's [Remote events and callbacks](https://create.roblox.com/docs/scripting/events/remote)
page explains the ordering:

> Ordering applies to when each handler starts, not when it finishes. If a handler yields,
> such as by calling `task.wait()` or `WaitForChild()`, Roblox can start handling the next
> message before the earlier handler resumes.

A remote is not a queue that waits for your handler to finish. It is a stream of starts. Any
yield opens a window for the next start.

## What the analyzer sees

With the rule enabled:

```text
warning[GB113] Trade.server.luau:7:2
  the handler reads 'profile', yields, then writes it again without a lock
  help: Another request can pass the same read before the first write returns. Take a
        per-player lock before the yield, or make the update atomic.
```

[GB113](/Plut/rules/gb113/) is opt-in and medium confidence. It reports the read, the yield
and the write on the same state root. It ignores a write before the yield, a lock taken
before the yield, and unrelated state.

## The fix

Make the operation atomic, or take a per-player lock before the first read:

```lua
local busy = {}

Remote.OnServerEvent:Connect(function(player)
	if busy[player] then return end
	busy[player] = true

	local profile = Profiles[player]
	if profile.Coins >= 10 then
		profile.Coins -= 10
	end

	busy[player] = nil
end)
```

For a balance, a transactional update against the server-owned value is better than a
read-modify-write across a yield. If the yield is a DataStore call, the update itself can be
atomic with `UpdateAsync` on a stable key.

A session recheck after the yield also closes the race:

```lua
if Profiles[userId] ~= profile then return end
```

That works because the handler confirms it still owns the same session object. A plain
re-read that is not compared to the old value is not a sanitizer.

## Do not confuse it with a range check

Adding `math.clamp` or a bigger balance does not close the window. The problem is time, not
the value. A lock, a transaction or a single atomic write addresses the time.

## Where to look first

Search the server for a handler that reads a profile, inventory or wallet, calls something
that yields, and then writes the same root. The common yields are DataStore methods,
`MarketplaceService`, `HttpService`, `TextService`, `task.wait` and `RemoteFunction:InvokeClient`.

Run `PLUT_ALL_RULES=1 plut .` to include the opt-in concurrency rule, or enable it in
`plut.toml`:

```toml
[rules]
GB113 = "on"
```

The [rule page](/Plut/rules/gb113/) lists the exact guard shapes and the known limits. The
[configuration guide](/Plut/getting-started/configuration/) shows how to enable an opt-in
rule for one review without changing the default for everyone.
