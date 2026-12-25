---
title: "Reviewing a client-side anti-cheat script"
description: "A checklist for reviewing a Roblox anti-cheat: which client signals are fragile, what to check on the detection remote, and what belongs on the server."
---

A client-side anti-cheat is a signal, not a boundary. The exploiter runs the client, so a
check can be deleted before it runs while an honest player still gets kicked when it is
wrong. Review the detector as three layers: what decides, which fragile signals it trusts,
and what the server does with the claim.

## 1. Anything that decides on the client is a false-ban generator

Client code cannot punish an exploiter, because the exploiter removes the call. It can
disconnect an honest player who cannot. [GB501](/Plut/rules/gb501/) reports a `Kick` in
client or shared code. The same applies to a crash loop, a teleport or a local ban list:
those are decisions made on the attacker's machine.

Send the observation to the server and let the server decide whether to log, rate-limit or
remove the player. The server should combine the claim with its own state, never accept it
as a verdict.

## 2. Known fragile signals

These are the checks the executor-detection threads keep rediscovering. Each has been
patched, each false-positives on ordinary play, and none is a security boundary.
[GB503](/Plut/rules/gb503/) reports them as a review prompt and is opt-in:

- `Stats.InstanceCount`, `Stats.UI2DTriangleCount`, `gcinfo()` and `collectgarbage()` in a
  file that also calls `Kick`.
- `LogService:GetLogHistory` and `LogService.MessageOut` with a `Kick`.
- `DescendantAdded` or `ChildAdded` counting with a `Kick`.
- `FindService`, `GetService`, `:IsA` or a `.ClassName` probe for a service only an
  executor, an explorer or a decompiler creates, such as `UGCValidationService`.
- `ContentProvider:GetAssetFetchStatus`.

The same check without a `Kick` is telemetry. Keep it if it is useful and send it to the
server; GB503 deliberately does not report that shape.

## 3. Executor APIs and script hiding

Game code that calls `getgc`, `hookfunction`, `setreadonly`, `getrawmetatable`, `getgenv`,
`getcustomasset` or `getnamecallmethod` is either inspecting the executor's own environment
or is a backdoor. [GB502](/Plut/rules/gb502/) reports the reference; neither explanation is
a boundary.

Setting `script.Parent = nil` or `getfenv().script = nil` hides a script from a casual
explorer only. The bytecode stays on the client and the garbage collector still holds it.
[GB504](/Plut/rules/gb504/) reports the pattern. Obfuscation and encrypted remotes raise
the time to read the code; the exploiter still holds the bytecode and the key.

## 4. Honeypots and weak tables are signals too

A honeypot waits for an instance an executor creates, and a weak-table check waits for a
garbage collection to empty an entry. Both can catch a careless executor, and both are
timing-dependent signals that can trip on a slow device or a normal cache. Weak-table
checks are too close to ordinary Luau for a dedicated rule; review them by hand as telemetry,
never as the thing that kicks.

## 5. Review the server end of the detection remote

A detector usually sends its verdict to the server. That remote is the part a static scan
sees first:

- The server must identify the accused player from the sender, not from a player or name
  argument. [GB106](/Plut/rules/gb106/) covers authorization by name; the same lesson
  applies to authorization by a client claim.
- The server must not pass a value from the message straight into `Kick`, a DataStore write,
  a currency change or a ban. [GB101](/Plut/rules/gb101/) follows a client-controlled value
  to authoritative state.
- The remote needs a rate limit and a sanity check on the number of claims one client can
  send. [GB112](/Plut/rules/gb112/) reports a handler without one.

If the server accepts "player X is cheating" and kicks or bans X, an exploiter can send the
message about someone else. Treat the message as one input next to server-side evidence such
as rate, position, reach or economy.

## 6. What actually protects the game

A client check can warn, collect a diagnostic or make a cheat less convenient. It cannot
protect the server. The protection is server-side:

- **Movement:** server authority and validation of speed, teleport distance and collision
  state against the server's view. See
  [Server authority fixes movement, not your remotes](/Plut/blog/roblox-server-authority/).
- **Combat:** validate range, line of sight, cooldown and the target's state on the server.
- **Economy:** compute prices and rewards from server data and make writes idempotent. See
  [Server-side validation](/Plut/blog/roblox-server-side-validation/).
- **Detection:** accept a client observation as one input, never as the verdict. See
  [Why a client-side anti-cheat cannot secure a game](/Plut/blog/roblox-client-side-anti-cheat/)
  and [Can an exploiter kick other players?](/Plut/blog/roblox-exploiter-kick/).

## Run the rules

The client-integrity rules are off by default except GB502. Turn on what you want in
`plut.toml`:

```toml
[rules]
GB503 = "on"
```

Or run every rule once to see the full picture:

```sh
PLUT_ALL_RULES=1 plut .
```

A finding is a prompt to read the file, not proof that the detector is wrong or that a game
is secure. The [limitations guide](/Plut/guides/limitations/) states what a static scan can
and cannot prove.
