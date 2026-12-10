---
title: "Auditing an inherited Roblox codebase for exploits"
date: 2026-12-10
excerpt: "A new team inherits a game and a list of rumours. Start with context, a baseline and the trust boundary, then review the findings that survive."
description: "A new team inherits a game and a list of rumours. Start with context, a baseline and the trust boundary, then review the findings that survive."
tags:
  - audit
  - adoption
authors:
  - xopoiii
---

An inherited Roblox project is usually a mix of old scripts, a Rojo tree that only partly
matches production and a list of "someone said this game was hacked" rumours. The first
scan is not the audit. It is the map.

## 1. Establish the context

Before the first finding, confirm what runs where. Plut resolves run context from a Rojo
sourcemap, a plain tree, a place file or an open Studio session. If the project has no
sourcemap, it reads `default.project.json`; without Rojo it uses filename suffixes.

```sh
plut . --print-context
```

The output lists each file as server, client, shared or unknown. An `unknown` file is a
review item before any security rule matters: the analyzer cannot decide whether a secret is
shipped or a handler is reachable.

## 2. Baseline the noise

Write a baseline and commit it:

```sh
plut . --write-baseline
plut . --baseline plut-baseline.json
```

The baseline is what makes an old codebase adoptable. It records existing findings so the
team can fail on new ones. Do not delete the baseline to make a run green; review it when a
rule changes or a file is rewritten.

## 3. Start with the trust boundary

The first pass is the client-to-server path: `OnServerEvent`, `OnServerInvoke`, BlinkBlox
`.On` handlers and the writes they reach. The default rules cover the high-confidence cases,
including [GB101](/Plut/rules/gb101/), [GB103](/Plut/rules/gb103/) and
[GB105](/Plut/rules/gb105/).

Then enable the opt-in rules that match the game:

```sh
PLUT_ALL_RULES=1 plut .
```

Opt-in does not mean "wrong". It means the rule is waiting for a corpus measurement. Read
the rule page before dismissing a finding. [GB112](/Plut/rules/gb112/) for a missing rate
limit and [GB113](/Plut/rules/gb113/) for a read-yield-write race are the usual next pass.

## 4. Triage with a record

`plut precision` turns a file of reviewed findings into a per-rule table with a Wilson
interval. It is a review record, not a baseline: it says what a person decided about a
finding, not that the finding should be hidden.

```text
GB101	tp	Shop.server.luau:12 - price write
GB201	fp	Admin.server.luau:40 - the string is a literal
GB403	?	not reviewed yet
```

The table is useful in two directions: it shows which rules deserve trust on this codebase,
and it shows which review questions keep repeating. The
[precision guide](/Plut/guides/precision/) has the format.

## 5. Fix by leverage, not by count

The highest-leverage fixes are usually not the most numerous:

- A server-owned catalog removes a class of price bugs.
- A per-player lock or an atomic update removes a class of duplication bugs.
- A receipt keyed on the purchase id removes a class of double grants.
- A userId-based admin check removes a class of authorization bugs.

Fix one class, rerun, and confirm the finding count moved for the reason you expected.

## 6. Leave a gate behind

A one-time audit has a half-life of one deploy. Add the scan to CI with a baseline and a deny
level the team will actually maintain. The
[GitHub Action guide](/Plut/guides/github-action/) shows the minimal workflow.

## What the audit cannot promise

A scan is a review aid. It cannot prove the absence of an exploit, and it cannot see a live
attacker. The [known limitations](/Plut/guides/limitations/) page is part of the deliverable:
write down what the team did not check, so the next person does not assume the scan covered
it.

For the platform model behind the checks, read
[Security and cheat mitigation tactics](https://create.roblox.com/docs/scripting/security/security-tactics).
