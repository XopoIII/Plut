---
title: "How to protect a Roblox game from exploiters, in order"
date: 2026-12-10
excerpt: "Start with the server as the source of truth, then remotes, rates, secrets and receipts. The order matters more than the length of the checklist."
description: "Start with the server as the source of truth, then remotes, rates, secrets and receipts. The order matters more than the length of the checklist."
featured: true
tags:
  - trust boundary
  - checklist
authors:
  - xopoiii
---

A client can send anything. That is not a bug in Roblox; it is the contract of every
client-server game. The server must treat a remote argument as a request, decide the
outcome from server state, and write only what it decided.

This page is the short version. Each section links to the specific failure it prevents.

## 1. Keep the server as the source of truth

The server owns progression, currency, inventory and the rules of the game. The client
renders the result and sends input. If a client says "I want to buy a sword", the server
looks up the sword's price, checks the balance and the distance, and only then writes.

The official Roblox guidance says the same thing: never trust the client, and keep logic
and data in `ServerScriptService` rather than a replicated container. See
[Security and cheat mitigation tactics](https://create.roblox.com/docs/scripting/security/security-tactics).

## 2. Validate every remote argument

`OnServerEvent` receives the player and whatever else the client sent. The types can be
anything the client chooses, and a table can be arbitrarily deep. Validate the shape, the
range, the ownership and the player's right to perform the action before the value reaches
a write.

```lua
ShopRemote.OnServerEvent:Connect(function(player, itemId)
	local price = Catalog[itemId]
	if not price then return end
	if player.leaderstats.Coins.Value < price then return end

	player.leaderstats.Coins.Value -= price
	player.Inventory[itemId] = true
end)
```

The vulnerable version is in [`examples/vulnerable-shop`](https://github.com/XopoIII/Plut/tree/main/examples/vulnerable-shop);
Plut reports the price write as
[GB101](/Plut/rules/gb101/).

## 3. Rate-limit the work, not just the message

Roblox queues excess reliable remote events instead of dropping them, so a flood still
becomes server work. A cooldown before an expensive call keeps one client from spending a
budget the whole server shares.

Do not rely on the network to punish the sender. Put a per-player window in front of
DataStore writes, teleports, HTTP requests and messages. [GB112](/Plut/rules/gb112/) is the
opt-in check for a handler that reaches one of those calls with no guard before it.

## 4. Keep secrets out of the client

Every `LocalScript`, client `Script` and replicated `ModuleScript` can be decompiled, even
if it never runs on the client. Server-only scripts in `ServerScriptService` or
`ServerStorage` do not replicate, but a module that mixes both sides exposes the server
half. The official
[access control guide](https://create.roblox.com/docs/scripting/security/access-control)
is explicit about both cases.

An API key belongs on the server or in a Roblox secret. Do not send it through
`FireClient` either. [GB301](/Plut/rules/gb301/) and [GB302](/Plut/rules/gb302/) catch the
literal and the send.

## 5. Make purchases idempotent

`ProcessReceipt` can be called again for the same receipt, including after a crash. A
handler that grants on every call gives the product away twice. Record the purchase id
before granting; the current API sample uses `UpdateAsync` on `PurchaseId`, and the newer
`BindReceiptHandler` path uses the same idea with `TransferRequestId`.
[GB309](/Plut/rules/gb309/) reports a direct handler that never names the purchase id.

## 6. Treat client-side detection as a signal

A check that runs on the client can be removed by the client. It can still kick an honest
player when it is wrong. Send the observation to the server, combine it with server-side
state such as rate, position, reach or economy, and let the server decide.
[GB501](/Plut/rules/gb501/) reports a client `Kick`; [GB503](/Plut/rules/gb503/) reports a
fragile detection built on a signal an honest client can trip. The
[anti-cheat review guide](/Plut/guides/reviewing-client-anticheat/) covers the full checklist,
including the server end of a detection remote.

## 7. Use server authority and device trust as layers

Roblox's server authority model prevents entire classes of movement cheating by simulating
the game on the server. It does not validate a remote argument for you: remote events still
exist, and the docs still ask you to check inputs for sanity. Read
[Server authority model](https://create.roblox.com/docs/projects/server-authority).

The Device Trust API returns a level; Roblox does not act on it. You decide whether to
limit trading or reject the session. The docs are clear that weak server-side validation
still works on a trusted device. See
[Device trust](https://create.roblox.com/docs/scripting/security/device-trust).

## 8. Scan for the shapes you cannot see by reading

A review of one handler is easy. The hard part is the value that crosses a module, the
write after a yield, or the key built from an instance name. A static analyzer does not get
tired of those.

```sh
plut .
plut . --format sarif
```

Start with the [installation guide](/Plut/getting-started/installation/) and the
[quick start](/Plut/getting-started/quick-start/). The [rule catalog](/Plut/rules/) states
what each rule reports and what it deliberately ignores.

No checklist replaces a threat model for the feature you are shipping. This one is the
minimum order that keeps the server in charge.
