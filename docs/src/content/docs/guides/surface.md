---
title: "Attack surface map and profiles"
description: "Inspect every remote, receipt, HTTP call and DataStore entry point with plut surface, and choose scan profiles."
---

## Mapping the attack surface

`plut surface` inspects a Roblox project and prints an inventory of its client-to-server
boundary, even when a security scan reports zero findings:

```sh
plut surface .
plut surface . --format markdown
plut surface . --format json
```

The report lists:

- **Detected frameworks:** Knit, Flamework, ByteNet, Zap, BridgeNet2, Warp, Red, RbxNet,
  ProfileStore/ProfileService, KeepBlox and BlinkBlox (detected automatically from package
  manifests and vendored module paths).
- **Remote handlers:** every server handler with its client-controlled parameters and
  visible guards (`typeof`, `bounds`, `utf8/len`, `auth`, `owner`, `rate-limit`).
- **Sensitive entry points:** `ProcessReceipt` / `BindReceiptHandler`, `HttpService`
  requests, `DataStore` writes, `MemoryStore` writes, and `ProximityPrompt`/`ClickDetector`
  triggers.

## Scan profiles

Use `--profile` to switch between curated rule presets without editing `plut.toml`:

| Profile | Command | What it runs |
| --- | --- | --- |
| `ci` | `plut .` (default) | High-precision rules suitable for a blocking CI gate. |
| `audit` | `plut . --profile audit` | All built-in security rules, including opt-in detectors (excludes pure hygiene `GB4xx`). |
| `backdoor` | `plut . --profile backdoor` | All code-execution, obfuscation, secret, and place-backdoor checks (`GB201`-`GB210`, `GB301`, `GB302`, `GB306`, `GB502`, `GB601`-`GB604`). |
| `economy` | `plut . --profile economy` | Currency, purchases, trading, DataStore, and duplication rules (`GB101`, `GB103`, `GB110`, `GB113`, `GB122`, `GB124`, `GB126`, `GB127`, `GB309`-`GB311`, `GB901`-`GB906`). |
| `strict` | `plut . --profile strict` | Every built-in rule, including hygiene rules. |

Profiles also work with `plut place` and `plut studio`:

```sh
plut place game.rbxl --profile backdoor --format html > audit.html
plut studio --profile audit
```
