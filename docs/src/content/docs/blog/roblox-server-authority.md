---
title: "Roblox server authority fixes movement, not your remotes"
date: 2026-12-10
excerpt: "Server authority stops a client from reporting its own position. It does not validate the arguments of a RemoteEvent, and the docs still ask you to check them."
description: "Server authority stops a client from reporting its own position. It does not validate the arguments of a RemoteEvent, and the docs still ask you to check them."
tags:
  - server authority
  - architecture
authors:
  - xopoiii
---

Roblox's server authority model makes the server simulate the game state and the client send
inputs. It prevents entire classes of cheating, such as flyhacks and speedhacks, because the
client is never trusted to report its own position or state.

It is not a substitute for validating a remote.

## What the model changes

The official
[Server authority model](https://create.roblox.com/docs/projects/server-authority) describes
the setup: `Workspace.AuthorityMode` set to `Server`, next-generation replication, the input
action system, deferred signals, fixed simulation and streaming. The client predicts, the
server corrects, and a misprediction rolls back.

That is a large improvement for movement and physics. It is also a specific engine feature,
not a general "the client is trusted less" switch.

## What it does not change

Remote events still exist in a server-authoritative place. The docs say they can be used for
discrete communication and as an input API, and that inputs should be checked for sanity
before they are processed. A remote argument can still be any value the client chooses.

Consider a purchase, a trade or an admin action. The server authority model does not decide
the price, the item owner or the player's permission. The handler still has to look those up
on the server.

```lua
ShopRemote.OnServerEvent:Connect(function(player, itemId, price)
	player.leaderstats.Coins.Value -= price
end)
```

The fact that the character is server-simulated does not make `price` server-owned. The
finding is the same:

```text
warning[GB101] Shop.server.luau:2:2
  the client value 'price' reaches the write at .Value
```

[GB101](/Plut/rules/gb101/) does not care which movement model the place uses. It follows
the value from the remote to the sink.

## A useful split

- **Movement and physics:** use server authority where the game needs it. It removes a
  whole class of client-reported state. A client-side detector that kicks on a movement
  signal is not a substitute; see
  [Reviewing a client-side anti-cheat script](/Plut/guides/reviewing-client-anticheat/).
- **Economy, inventory, progression, moderation:** validate the request and write from
  server state. Server authority does not do this for you.
- **Prediction:** keep the client's prediction free of authority. A predicted value is a
  guess, not a decision.

The `InputAction` path does not remove the need for sanity checks either. The docs explicitly
say inputs should be checked before they affect the simulation. A client can still send a
value that is valid in type and nonsensical in range.

## Why this matters for a review

A team can adopt server authority and assume the security work is done. The movement bugs
disappear, which makes the remaining trust-boundary bugs easier to miss. Run the analyzer on
the same project and look at the remote handlers, not the character controller:

```sh
plut . --ruleset trust-boundary
```

The [rule catalog](/Plut/rules/) lists the data and concurrency checks, and
[GB113](/Plut/rules/gb113/) covers the read-yield-write race that server authority does not
address. For the platform details, read the
[Security and cheat mitigation tactics](https://create.roblox.com/docs/scripting/security/security-tactics)
page, which separates the server-as-source-of-truth principle from the engine feature. The
[runtime semantics guide](/Plut/guides/semantics/) explains how Plut resolves the context
before a rule runs.
