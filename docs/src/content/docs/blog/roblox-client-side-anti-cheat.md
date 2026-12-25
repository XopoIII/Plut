---
title: "Why a client-side anti-cheat script cannot secure a Roblox game"
date: 2026-12-10
excerpt: "A check that runs on the client can be removed before it runs. It can still kick an honest player, so keep the decision on the server."
description: "A check that runs on the client can be removed before it runs. It can still kick an honest player, so keep the decision on the server."
tags:
  - client integrity
  - anti-cheat
authors:
  - xopoiii
---

A client-side anti-cheat script is not a boundary. The exploiter controls the client: the
code, the events, the values and the moment the check runs. Roblox's own guidance says any
security measure that relies on client-side enforcement will eventually be bypassed.

What a client check can do is produce a signal. What it cannot do is decide.

## The signal is not the decision

The executor-detection threads keep rediscovering the same few signals: `Stats` instance
counts, the log history, a service a decompiler creates, an asset fetch status. Each has
been patched, each false-positives on ordinary play, and none of them is proof.

```lua
local Stats = game:GetService("Stats")
local before = Stats.InstanceCount
if Stats.InstanceCount ~= before then
	player:Kick("detected")
end
```

```text
warning[GB503] Client.luau:3:5
  this client detection uses `Stats.InstanceCount`
```

[GB503](/Plut/rules/gb503/) is opt-in because the signal is a review prompt, not a verdict.
The same check used for telemetry, with no `Kick`, is not a detection.

## A heap spike is the same signal with more noise

The next round of detector threads watches the Luau heap instead: sample `gcinfo()`, compare
the delta with the previous frame, kick when it jumps. The number is real, but it is not
evidence either. A weak device, a large asset load or an ordinary allocation burst moves it,
and in the shipped detectors players who never injected anything were flagged just by joining.
An executor can also wrap `gcinfo` before the check runs, so the detector measures an
instrument the attacker controls.

Keep the same rule: send the sample to the server if it is worth keeping, compare it with
server-side state, and never let a client heap counter decide a kick. A heap poll that only
reports is telemetry; the same poll with a `Kick` is the fragile-detection shape that
[GB503](/Plut/rules/gb503/) exists to surface, and the rule reports `gcinfo()` and
`collectgarbage()` next to the `Stats` counters.

## Kick from the client kicks the wrong person

A `Kick` call in client code runs on that client. It can disconnect the honest player who
cannot remove the check. It cannot remove the exploiter, who simply deletes the call.

```text
warning[GB501] Detector.luau:3:2
  client code calls Kick
```

[GB501](/Plut/rules/gb501/) reports the client `Kick` because the decision belongs on the
server. Send the observation to the server, combine it with server-side state such as rate,
position, reach or economy, and let the server decide whether to log, rate-limit or remove
the player.

## Hiding the script does not help

`script.Parent = nil` and `getfenv().script = nil` make a casual explorer work harder. The
bytecode is still on the client and the garbage collector still holds it. [GB504](/Plut/rules/gb504/)
reports the pattern for the same reason: it is not a boundary.

Obfuscating the detector or encrypting the remote does not change who runs the code. The
exploiter holds the bytecode and the decryption key at the same time, and can read the code
or replay the traffic on their own machine. It raises the time to understand a script, not
the trust boundary.

## A weak table is the same signal

Another popular check watches a weak table for garbage collection. The detector stores a
reference with `__mode = "v"`, forces a collection, and treats an emptied entry as proof that
an executor holds the object. Ordinary Lua code uses weak tables for caches, and the
collection timing depends on the client, so the signal is noisy and the executor can drop
the reference before the check runs. It is the heap counter again with fewer moving parts.

The same applies to a bait instance. A saveinstance tool creates a service such as
`UGCValidationService`; a detector waits for an instance with that `ClassName` and punishes
the client. [GB503](/Plut/rules/gb503/) reports a `FindService`, `GetService`, `:IsA` or
`.ClassName` probe for these executor-only services. Weak-table checks are not a separate
rule because they are too close to normal Luau to trigger on without noise; review them as
signals, never as a verdict.

## What belongs on the server

- **Movement:** validate speed, teleport distance and collision state against the server's
  view. Server authority, where it fits, prevents entire classes of movement cheating.
- **Combat:** validate range, line of sight, cooldown and the target's state. Do not accept
  a damage number from the client.
- **Economy:** compute prices and rewards from server data, and make writes idempotent.
- **Detection:** accept a client observation as one input, never as the verdict.

A client check can still improve the experience: it can warn, collect a diagnostic or make
a cheat less convenient. It cannot be the thing that protects the server. The official
[Security and cheat mitigation tactics](https://create.roblox.com/docs/scripting/security/security-tactics)
page states the principle and the limits.

## Review the whole detector

A detector is usually a file with a `Kick`, a few signals and a remote. Review the server
side of that remote first: if the server accepts a "player is cheating" message and kicks
on it, the exploiter can send the message about someone else. [GB106](/Plut/rules/gb106/)
covers authorization by name; the same lesson applies to authorization by a client claim.
The [anti-cheat review guide](/Plut/guides/reviewing-client-anticheat/) walks through the
whole file as a checklist.

Run `PLUT_ALL_RULES=1 plut .` to see the opt-in client-integrity rules, then decide which
findings are real. The [rule catalog](/Plut/rules/) explains the boundary of each one, and
the [limitations guide](/Plut/guides/limitations/) states what a static scan can and cannot
prove about a detector.
