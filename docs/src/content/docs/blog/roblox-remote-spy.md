---
title: "Roblox Remote Spy: it shows the calls, not the weakness"
date: 2026-12-10
excerpt: "A remote spy logs what your client sends. That is expected: a remote is a public message. The question is what the server does with it."
description: "A remote spy logs what your client sends. That is expected: a remote is a public message. The question is what the server does with it."
tags:
  - remote events
  - threat model
authors:
  - xopoiii
---

A remote spy is a tool that logs the remote calls a client makes: the remote name, the
arguments, the direction and the time. Exploiters use it because it makes the client-server
protocol visible without guessing.

It does not find a vulnerability by itself. It finds the surface. The vulnerability is what
the server does when one of those calls arrives with different arguments.

## The client is allowed to see the call

Your `LocalScript` has to call `FireServer` to send the request. The client owns that code
and the remote object, so the call is observable. Moving the remote, renaming it or hiding
the script does not change that.

The security property is not "the client cannot see the remote". It is "the server does not
trust what the remote carries".

## What a log tells an attacker

A spy turns an unknown protocol into a list:

```text
BuyItem:FireServer("sword", 1)
BuyItem:FireServer("shield", 250)
```

The next request can use the same remote with a different second argument. If the handler
uses that argument as the price, the spy just showed the attacker which field to change.
That is the same finding [GB101](/Plut/rules/gb101/) reports without a spy: a client value
reaches a write.

## What to do about it

Assume every remote call is public, then make the public call harmless:

- The server owns the catalog, the price and the balance; the client sends an item id, not
  a price.
- The server validates the player, the item and the state; the client cannot choose the
  result.
- Expensive handlers have a per-player limit; a spy also shows how often a call can be
  repeated.

A rate limit does not hide the remote either. It reduces the work one client can cause:

```lua
local cooldowns = {}

Remote.OnServerEvent:Connect(function(player, amount)
	if os.clock() - (cooldowns[player] or 0) < 1 then return end
	cooldowns[player] = os.clock()

	DataStore:SetAsync("player_" .. player.UserId, amount)
end)
```

Without the guard, the finding is:

```text
warning[GB112] Bank.server.luau:2:2
  the handler calls DataStore:SetAsync without a per-player cooldown; one client can
  repeat it as fast as it sends
```

[GB112](/Plut/rules/gb112/) is opt-in because a missing local guard is a reason to read the
handler, not proof of a bug.

## What not to conclude

- A remote spy does not mean the game is already compromised. It means the protocol is
  visible, which it always was.
- Obfuscating the remote name is not a fix. The client still has to call it.
- A client-side check that detects the spy is not a boundary; the spy runs before the check.

The practical review is the server handler. Open every `OnServerEvent`, `OnServerInvoke` and
BlinkBlox `.On` handler, and ask what the first request would do if the second argument
were `0`, `nil` or a table. The [Remote events and callbacks](https://create.roblox.com/docs/scripting/events/remote)
page lists the argument rules and the throttling behaviour; the
[quick start](/Plut/getting-started/quick-start/) shows the same idea on a two-file shop.
