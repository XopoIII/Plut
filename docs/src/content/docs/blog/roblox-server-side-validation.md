---
title: "Server-side validation for Roblox: a checklist that holds"
date: 2026-12-10
excerpt: "Type checks are the beginning, not the end. Validate the shape, the range, the ownership and the player's right to act, then write from server state."
description: "Type checks are the beginning, not the end. Validate the shape, the range, the ownership and the player's right to act, then write from server state."
tags:
  - trust boundary
  - validation
authors:
  - xopoiii
---

A validation checklist that stops at `typeof(value) == "number"` is a type check, not a
security check. The client can send a number that is negative, infinite, out of range, or
valid for a different player. The server needs to prove four things before it writes.

## 1. The shape

The argument is what the handler expects: a string, a number, an `Instance`, a table with
known fields. Reject everything else. For a table, check each field the server reads; do
not pass the client table to a serializer or a DataStore.

```lua
if typeof(itemId) ~= "string" then return end
if #itemId > 64 then return end
```

[GB114](/Plut/rules/gb114/) reports a client string or table that reaches a sink without a
length and shape check. This is an availability problem as much as a correctness problem:
invalid UTF-8 makes a DataStore write fail, and a deeply nested table costs serialization
time.

## 2. The range

A number needs a finite bound, not just a type. DataStores reject `NaN` and infinity, and
`math.clamp` does not turn `NaN` into a number.

```lua
if amount ~= amount or math.abs(amount) == math.huge then return end
if amount < 1 or amount > 100 then return end
```

The two-sided bound matters: `amount < 100` still admits negative infinity.
[GB110](/Plut/rules/gb110/) reports a client number that reaches a DataStore without both
checks.

## 3. The ownership

An `Instance` argument is not automatically an item the player owns. A client can send
`workspace.Baseplate`, another player's character, or a part under `ServerScriptService`.
The type check says it is an `Instance`; it does not say what class it is or where it lives.

```lua
if typeof(item) ~= "Instance"
	or not item:IsA("BasePart")
	or not item:IsDescendantOf(workspace.WorldDrops)
then
	return
end
```

[GB111](/Plut/rules/gb111/) reports a client-controlled `Instance` that reaches
`:Destroy()`, a parent write or another authoritative operation without all three checks.
The server-owned root in the third check is what makes it an allow-list.

## 4. The right to act

The player is the one the server saw, so pass `player`, never a player id from the
argument. Then check that this player may perform the action: the balance, the cooldown,
the group rank, the distance, the game state. [GB106](/Plut/rules/gb106/) reports a
privileged branch guarded by `Player.Name` or `DisplayName`; names change and display names
can be copied.

A lookup is not a validation by itself either. `Catalog[itemId]` is safe only when
`Catalog` is server-owned and the result is the whole decision. If the handler then uses a
second client value to decide the price, the first check did not help.

## Put the guard before the work

A guard clause that returns is easy to review. A guard inside a branch, after a yield, or
inside a helper that returns a boolean is easier to get wrong. [GB113](/Plut/rules/gb113/)
is the concurrency case: read state, yield, then write the same state, and two requests can
both pass the same check.

## What the analyzer can and cannot do

Plut follows the value through locals, local functions and required modules, and it
recognises common guards such as `typeof`, `math.clamp`, a two-sided numeric bound and a
sanitizer call. It does not prove that a guard is semantically correct: a check that names
the value but uses the wrong limit is still a check. The finding is a prompt to read the
path, not a verdict.

Start with [GB101](/Plut/rules/gb101/), the rule the project exists for, then enable the
opt-in rules that match the feature you are reviewing. The [rule catalog](/Plut/rules/)
states each rule's false-positive boundary. For the platform model, read
[Security and cheat mitigation tactics](https://create.roblox.com/docs/scripting/security/security-tactics).
The [runtime semantics guide](/Plut/guides/semantics/) explains the context that decides
which handler a rule even sees.
