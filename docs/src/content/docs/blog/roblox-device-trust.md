---
title: "Roblox Device Trust API: a signal, not a substitute for validation"
date: 2026-12-10
excerpt: "The Device Trust API returns a level. Roblox does not act on it; you decide. Weak server-side validation still works on a trusted device."
description: "The Device Trust API returns a level. Roblox does not act on it; you decide. Weak server-side validation still works on a trusted device."
tags:
  - device trust
  - architecture
authors:
  - xopoiii
---

The Device Trust API checks whether a player's device can be trusted as they join and gives
the server a device trust level. It is optional, and Roblox does not take any action based on
the result. You decide how the game responds.

That last sentence is the important one. Device trust is a signal, not a security boundary.

## What the API gives you

The official [Device trust](https://create.roblox.com/docs/scripting/security/device-trust)
page describes the intended uses: separate places for different trust levels, limit sensitive
features such as trading, or reject a session. The server reads the level and makes a
decision.

The decision can be strict. It can also be wrong, which is why it is a product choice: a new
device, a platform update or a false negative can lock out a legitimate player.

## What it does not replace

The same page says it directly: device trust does not replace the principles on the security
tactics page. Exploits that rely on weak server-side validation still work on trusted
devices.

A trusted device can still send a remote with a price of `1`. A trusted device can still send
an item instance it does not own. A trusted device can still send `NaN` to a DataStore. The
trust level says something about the device, not about the request.

```text
warning[GB101] Shop.server.luau:2:2
  the client value 'price' reaches the write at .Value
```

[GB101](/Plut/rules/gb101/) is the same finding whether the session is trusted or not.

## Where it fits

- **Use it as a risk input.** Combine it with account age, server-side behaviour and the
  action's sensitivity.
- **Do not use it as the only gate for a trade or a purchase.** The handler still validates
  the item, the price and the player.
- **Do not put the trust level in a client claim.** The server reads it; the client does not
  decide it.
- **Keep a fallback.** A device that fails the check should have a path that does not
  silently break a legitimate player.

The API is most useful when the game already has a correct server-authoritative model. It
adds a signal to a decision that is already made on the server. It does not create that
decision.

## Review the sensitive features

List the actions where a compromised session would hurt: trading, gifting, withdrawals,
admin commands, ranked matches. For each one, ask what the server checks independently of
device trust. If the answer is "the device level", the feature needs a second check.

The [rule catalog](/Plut/rules/) groups those checks under the trust boundary, the
[server-side validation checklist](/Plut/blog/roblox-server-side-validation/) is the
minimum set, and the
[anti-cheat review guide](/Plut/guides/reviewing-client-anticheat/) covers the client-side
signals that are not a substitute for it. The
[security tactics](https://create.roblox.com/docs/scripting/security/security-tactics) page
states the split between the device signal and the server decision. The
[runtime semantics guide](/Plut/guides/semantics/) explains where the server reads the
level and why a client claim is not the same value.
