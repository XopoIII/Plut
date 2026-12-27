---
title: "Backdoors in free models"
description: "What a Roblox backdoor looks like in Luau, which Plut rules catch it, and how to audit a free model or place file."
---

A Roblox backdoor is code the game did not mean to run: a free model that calls
`loadstring` on a computed string, loads an external numeric asset ID with `require(id)`
or `InsertService:LoadAsset`, hides payloads behind 200 spaces off-screen, or ships an
obfuscated loader inside a disabled script.

## Run the backdoor profile

Use `--profile backdoor` to turn on every code-execution, obfuscation, secret, and
place-backdoor check in one command:

```sh
plut . --profile backdoor
plut place model.rbxm --profile backdoor
```

## Backdoor rules

| Rule | Default | What it reports |
| --- | --- | --- |
| [`GB201`](/Plut/rules/gb201/) | on | `loadstring` called with a string built at runtime. |
| [`GB202`](/Plut/rules/gb202/) | on | `require` called with an id assembled at runtime. |
| [`GB203`](/Plut/rules/gb203/) | on | `loadstring` handed a literal hidden in `\x` or `\ddd` escapes. |
| [`GB204`](/Plut/rules/gb204/) | off | A call to `getfenv` or `setfenv`. |
| [`GB205`](/Plut/rules/gb205/) | off | `require(1234567890)` loading an external numeric Roblox asset ID. |
| [`GB206`](/Plut/rules/gb206/) | on | `InsertService:LoadAsset` / `LoadAssetVersion` with a dynamic ID. |
| [`GB207`](/Plut/rules/gb207/) | on | Known obfuscator fingerprints (Luraph, MoonSec, IronBrew, Prometheus, PSU) and encoded `require`/`loadstring` via `string.char`, `string.reverse`, or `getfenv()[...]`. |
| [`GB208`](/Plut/rules/gb208/) | on | Dangerous code pushed far off-screen behind 160+ spaces or tabs. |
| [`GB209`](/Plut/rules/gb209/) | off | Hardcoded Discord/Telegram webhook or raw paste payload URLs. |
| [`GB210`](/Plut/rules/gb210/) | on | Runtime `Instance.new("Script")` or `.LinkedSource` assignment. |
| [`GB601`](/Plut/rules/gb601/) | on | `ServerScriptService.LoadStringEnabled` enabled in a place or `default.project.json`. |
| [`GB603`](/Plut/rules/gb603/) | on | Disabled script (`Disabled = true`) in a `.rbxl`/`.rbxm` file containing a backdoor pattern. |
| [`GB604`](/Plut/rules/gb604/) | off | Server remote handler with no matching client caller in the project. |

## Allowlisting trusted asset IDs

If your game intentionally loads a reviewed numeric asset ID with `require(id)`, allowlist
it in `plut.toml`:

```toml
[rule.GB205]
allowed_asset_ids = [1234567890]
```

## Audit a model before it ships

1. Put the model in a test place or export it as `.rbxm`.
2. Run `plut place model.rbxm --profile backdoor` (or `--format html > audit.html`).
3. Review every `GB2xx` and `GB6xx` finding, including dormant disabled scripts (`GB603`).
4. Check `plut surface .` to verify no unexpected remotes or `HttpService` calls were added.
