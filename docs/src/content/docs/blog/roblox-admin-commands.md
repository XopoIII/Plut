---
title: "Admin commands by display name are a backdoor"
date: 2026-12-10
excerpt: "Display names are not unique and names can change. Authorization must use a server-owned id or a permission the server granted, not a string from the client."
description: "Display names are not unique and names can change. Authorization must use a server-owned id or a permission the server granted, not a string from the client."
tags:
  - authorization
  - admin
authors:
  - xopoiii
---

An admin panel is a small feature with a large blast radius. A name check is the most common
shortcut, and it is not an authorization check.

```lua
if player.Name == "Admin" then
	player:Kick("no")
end
```

The branch is guarded by a string the player can change. Display names are even weaker:
multiple players can share one, and a copycat account can look identical in the player list.
The server has no reason to treat the string as identity.

## What Plut reports

```text
warning[GB106] Admin.server.luau:1:1
  this privileged branch is guarded by a player name
```

[GB106](/Plut/rules/gb106/) is opt-in. It reports an `if` that compares `.Name` or
`.DisplayName` for equality and whose body reaches `Kick`, `Teleport`, `SetAsync`,
`UpdateAsync`, `PromptPurchase` or a `.Value` write. It ignores a name comparison whose
branch only displays or logs, and it ignores a `UserId` check.

## Use a server-owned identity

`player.UserId` is stable for the life of the account. A group rank fetched on the server is
a permission the server owns. A table of admin ids loaded from a server module is another.

```lua
local AdminUserIds = {
	[123456789] = true,
}

local function isAdmin(player)
	return AdminUserIds[player.UserId] == true
end

AdminRemote.OnServerEvent:Connect(function(player, action)
	if not isAdmin(player) then return end
	performAdminAction(player, action)
end)
```

The remote still needs its own validation: `action` is client input, and an admin command
that takes a target must resolve the target on the server. The identity check is the first
gate, not the whole handler.

## Do not trust a client claim

A common variant is a remote that says "I am an admin" and a server that believes it:

```lua
AdminRemote.OnServerEvent:Connect(function(player, isAdmin)
	if isAdmin then
		-- ...
	end
end)
```

The client chooses the boolean. The same applies to a `Player` instance sent as proof, a
group rank sent as a number, or a "role" string. The server must look up the permission
itself.

## The smaller checks that matter

- Use `UserId`, not `Name` or `DisplayName`, for identity.
- Fetch group rank on the server with the current API, not from a remote argument.
- Keep the admin list in `ServerScriptService` or a server-only module.
- Log the action with the actor and the target, so a mistake is visible.
- Rate-limit destructive commands; an admin account can be compromised too.

The [rule catalog](/Plut/rules/) lists the trust-boundary checks, and the
[security tactics](https://create.roblox.com/docs/scripting/security/security-tactics) page
states the server-as-source-of-truth model. Names are for display; they are not a permission
system. The [runtime semantics guide](/Plut/guides/semantics/) explains how Plut decides
which script can even reach the branch.
