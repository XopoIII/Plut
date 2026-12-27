<!-- markdownlint-disable MD033 -->
<!-- markdownlint-disable MD041 -->

<div align="center">

# 🐾 Plut

**Security analysis for Luau and Roblox projects.**

[![CI](https://img.shields.io/github/actions/workflow/status/XopoIII/Plut/ci.yaml?branch=main&style=flat-square&label=CI)](https://github.com/XopoIII/Plut/actions)
[![License](https://img.shields.io/github/license/XopoIII/Plut?style=flat-square&color=informational)](LICENSE-MIT)
[![Release](https://img.shields.io/github/v/release/XopoIII/Plut?style=flat-square)](https://github.com/XopoIII/Plut/releases/latest)
[![Docs](https://img.shields.io/badge/docs-xopoiii.github.io-4f8fc0?style=flat-square)](https://xopoiii.github.io/Plut/)
[![Blog](https://img.shields.io/badge/blog-xopoiii.github.io-4f8fc0?style=flat-square)](https://xopoiii.github.io/Plut/blog/)
[![crates.io](https://img.shields.io/crates/v/plut-core?style=flat-square&label=crates.io)](https://crates.io/crates/plut-core)

</div>

**Plut is a static security analyzer for Luau and Roblox projects.** It follows the value a
client controls from a `RemoteEvent`, `RemoteFunction` or BlinkBlox event until it reaches
server state the server should never let it write.

```sh
rokit init                      # once, if the project has no rokit.toml
rokit add XopoIII/Plut plut     # or cargo install plut-cli, or a release binary
plut .
```

![Plut on the bundled vulnerable shop: a GB101 finding, the handler trace and the metrics report](docs/public/images/cli-demo.gif)

On the bundled vulnerable shop, `plut examples/vulnerable-shop` prints:

```text
warning[GB101] src/ServerScriptService/Shop.server.luau:12:2
  the client value 'price' reaches the write at .Value
  help: A client can send any value here. Decide the amount, the price or the result on the server, and use the value only as a request.

2 files, 1 finding (0 errors, 1 warning, 0 info), 0 suppressed, 0 baselined, 114ms
```

It reads a Rojo project, a plain tree, a `.rbxl` place file or an open Studio session. It
is not a linter, a formatter or a runtime anti-cheat. It replaces none of your tools:
`stylua` formats, `selene` lints style, `luau-lsp` checks types, and Plut owns the trust
boundary. The [comparison page](https://xopoiii.github.io/Plut/guides/comparison/) states
where each one stops.

Read the [documentation](https://xopoiii.github.io/Plut/), the
[blog](https://xopoiii.github.io/Plut/blog/) for the failures people search for, or the
[`llms.txt`](https://xopoiii.github.io/Plut/llms.txt) map for coding agents. LuneBlox and
Lute projects use the same pipeline with runtime-specific source and sink rules. More
projects are listed at <https://xopoiii.github.io/>.

## Why

Luau's built-in lints are about style and correctness, not security. The Roblox exploit
surface is not memory safety; it is a `RemoteEvent` handler that trusts its arguments.

```lua
-- ServerScriptService/Shop.server.luau
ShopRemote.OnServerEvent:Connect(function(player, itemId, price)
    player.leaderstats.Coins.Value -= price   -- price came from the client
    player.Inventory[itemId] = true           -- so did itemId
end)
```

Nothing in the existing toolchain says a word about this file. Plut does.

## What it does

- Resolves run context (`server` / `client` / `shared`) from a Rojo sourcemap, a plain
  tree, a place file or Studio.
- Parses Luau with `full_moon`; a file that fails to parse is a `GB000` finding, never a
  silent skip.
- Runs 79 built-in rules: 69 `GB`, 5 LuneBlox (`LNB`) and 5 Lute (`LT`). `GB000` reports
  a file that could not be analyzed; `plut --list-rules` prints the rest of the catalog.
- Recognizes popular Roblox frameworks (Knit, Flamework, ByteNet, Zap, ProfileStore,
  KeepBlox, BlinkBlox) automatically, and checks `.rbxl` / `default.project.json` security
  properties (`LoadStringEnabled`, disabled backdoor scripts).
- Ships scan profiles (`--profile ci|audit|backdoor|economy|strict`), an attack-surface
  mapper (`plut surface`), and human, JSON, SARIF 2.1.0, HTML, Markdown, SVG and prompt
  outputs with a baseline file.
- Runs project-specific rules written in TOML (zero dependencies) or Luau (with AST and
  taint facts).
- Speaks MCP on stdio for coding agents and LSP on stdio for editors.
- Suggests fixes and measures maintainability metrics.

## When to use it

- The game has `RemoteEvent` or `RemoteFunction` handlers that write currency, inventory,
  progression or moderation state.
- A value crosses a module, and a single-file review keeps missing it.
- A legacy codebase needs a baseline before it can adopt a security gate.
- A coding agent needs a deterministic finding instead of a model's opinion.
- CI should fail when a new client-to-server path appears.

## When not to use it

- The question is formatting, style or types. Use `stylua`, `selene` and `luau-lsp`.
- You need a runtime anti-cheat or a sandbox. Plut is a static analyzer.
- You need proof that a game is secure. A quiet run is not that proof.
- The project has no server code and no client-to-server boundary.

## How it compares

| Question | Tool |
| --- | --- |
| Is the code formatted? | `stylua` |
| Is it idiomatic, and does it misuse the standard library? | `selene` |
| Does it type-check, and what is this symbol? | `luau-lsp` |
| Did a client-controlled value reach a trusted server operation? | Plut |

The tools compose. The
[comparison page](https://xopoiii.github.io/Plut/guides/comparison/) has the table with the
boundary each one owns.

## Install

Prebuilt binaries are attached to every [GitHub release](https://github.com/XopoIII/Plut/releases):
Linux x86_64, macOS arm64/Intel and Windows x86_64. Checksums are published next to them.

With [Rokit](https://github.com/rojo-rbx/rokit):

```sh
rokit add XopoIII/Plut plut
```

From crates.io:

```sh
cargo install plut-cli
```

From source:

```sh
cargo install --git https://github.com/XopoIII/Plut
```

The [VS Code extension](https://github.com/XopoIII/vscode-plut) runs `plut lsp` and shows
the same findings in the editor; its `.vsix` is attached to its releases.

The project model and the rules are also libraries:

```sh
cargo add plut-core plut-rules
```

```rust
use plut_rules::gb101::Gb101;
use plut_rules::{FileCtx, Rule};

// `file` is a plut-core SourceFile, `parsed` a plut-syntax ParsedFile.
let ctx = FileCtx { file: &file, parsed: &parsed, dependencies: &[] };
let findings = Gb101.check(&ctx);
```

Every rule is a type behind the `Rule` trait, so a tool can run one rule, a ruleset or
the whole registry over a file.

## Use

```sh
# what will be analyzed, and where each file runs
plut --print-context

# analyze the current directory, or use a curated profile
plut
plut --profile audit
plut --profile backdoor

# map every remote, receipt, HttpService and DataStore entry point
plut surface

# analyze another project
plut ../BlinkBlox

# a plain Luau project with LuneBlox semantics
plut --model plain --target luneblox ../luneblox-project

# list every rule, or explain one
plut --list-rules
plut --explain GB201

# show the machine-readable patches attached to findings
plut --fix

# speak MCP or LSP on stdio
plut mcp
plut lsp

# analyze an open Studio place, or a place file without Studio
plut studio
plut place game.rbxl

# explain why a rule is quiet: handlers, taint and sanitizers
plut trace

# output for a pull request, standalone HTML report, or maintainability numbers
plut --format markdown
plut --format html > plut-report.html
plut metrics ../fish --top 5
```

## Rules

`plut --list-rules` prints the severity, confidence, default, targets, CWE and name of
every catalogued rule; `plut --explain GB201` describes one. Every rule has a page under
[`docs/src/content/docs/rules`](docs/src/content/docs/rules/index.md) with its default
and its false-positive boundary.

`PLUT_ALL_RULES=1 plut .` runs every built-in rule, including the opt-in ones. This is a
development switch for measuring a rule on a real project, not a release gate.

## Custom rules

A project can add checks in Luau under `.plut/rules/`. Plut runs them through `luneblox`
when the directory has at least one file, and reports their findings through the same
human, JSON, SARIF and baseline path as the built-in catalog.

```lua
-- .plut/rules/no_print.luau
return {
	id = "C001",
	severity = "warning",
	contexts = { "client" },
	check = function(file, api)
		local findings = {}
		for _, token in api.tokens(file) do
			if token.kind == "name" and token.text == "print" then
				table.insert(findings, {
					line = token.line,
					column = token.column,
					message = "client code must not print",
				})
			end
		end
		return findings
	end,
}
```

The runtime is optional: a project without custom rules never needs it. See the
[Custom rules guide](https://xopoiii.github.io/Plut/guides/custom-rules/) for the API,
configuration and failure behavior.

## GitHub Action

Plut ships as a composite GitHub Action. It downloads the release binary for the runner
and runs the scan, failing the step when a finding is at or above the deny level.

```yaml
name: Plut

on:
  pull_request:

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7.0.1
      - uses: XopoIII/Plut@v2.29.0
        with:
          path: .
          args: --format sarif
```

Inputs: `path` (project directory, default `.`), `args` (flags passed before the path,
such as `--baseline plut-baseline.json` or `--deny error`), `version` (release tag to
download, default `latest`; pin it for reproducibility) and `summary` (append a Markdown
table to the step summary). Supported runners: Linux x86_64, macOS arm64 and x86_64,
Windows x86_64.

Tags: `luau`, `roblox`, `security`, `static-analysis`, `code-quality`, `client-to-server`.

See the [GitHub Action guide](https://xopoiii.github.io/Plut/guides/github-action/) for
SARIF upload and baseline usage.

When a sourcemap is missing, Plut generates it with `rojo sourcemap` and caches it under
`.plut/`. If Rojo is not installed, it reads `default.project.json` directly, then falls
back to filename suffixes (`.server.luau`, `.client.luau`).

## Metrics

`plut metrics` is a maintainability report, not a security scan. It prints raw line
counts (LOC, SLOC, comments, blanks, approximate logical lines), cyclomatic complexity per
function with Radon's A-F ranks, a maintainability index (A-C) and the Halstead volume
behind it. `--format json` is a versioned document, and `--max-cc N` and `--min-mi A|B|C`
exit 1 when a function crosses the threshold or a file falls below the MI floor.

The report is advisory: a complex function is a place to review, not a defect.

## Testing the boundary

The corpora are pinned by commit and downloaded by script; none of them is vendored.

| Corpus | Pinned | What it checks | Script |
| --- | --- | --- | --- |
| Precision | 54 projects | every rule on, no unjustified findings | `scripts/corpus-report.sh` |
| Vulnerable | 12 expected findings | recall on known anti-patterns | `scripts/vulnerable-report.sh` |
| Places | 7 place files | load and robustness, 2006-2026 | `scripts/place-report.sh` |
| `GB117` | 17 projects | 13 positives, 4 negatives | `scripts/gb117-report.sh` |
| `GB118` | 31 projects | 5 positives, 19 negatives, 7 edge cases | `scripts/gb118-report.sh` |
| Standalone | 14 projects | 7 LuneBlox, 7 Lute | `scripts/standalone-report.sh` |

Fetch and measure a corpus with its `scripts/fetch-*.sh` and `scripts/*-report.sh`
pair. The precision corpus is measured with every rule on:

```sh
sh scripts/fetch-corpus.sh
PLUT_ALL_RULES=1 sh scripts/corpus-report.sh
```

## Design

Three principles, in order:

1. **Run context first.** A rule that fires in the wrong context is noise. Plut resolves
   context from the instance tree before any rule runs.
2. **Precision over recall.** A rule ships only if every finding on real code is worth
   reading. A rule that needs exceptions to stay quiet is narrowed or removed.
3. **Never silently skip a file.** A parse failure is a finding (`GB000`), not a warning.

## Layout

```
crates/
  plut-cli/      command line, custom-rule runner, output selection
  plut-core/     project model, sourcemap, run context, config
  plut-syntax/   full_moon wrapper: parse, spans, line index
  plut-rules/    rule trait, registry, built-in rules
  plut-taint/    interprocedural taint engine: CFG, state, transfer, sanitizers
  plut-report/   human, JSON, SARIF, baseline
  plut-metrics/  raw lines and cyclomatic complexity (Radon-style)
```

## Frequently asked questions

**What is Plut?** A static security analyzer for Luau and Roblox projects. It follows a
client-controlled value across modules until it reaches a server-side sink, and reports
the crossing of the trust boundary.

**What does it not do?** It does not format, lint style, or type check. `stylua` formats,
`selene` lints style, `luau-lsp` checks types.

**Does Plut replace selene and luau-lsp?** No. They answer different questions: style,
types, and the client-to-server boundary. See the
[comparison page](https://xopoiii.github.io/Plut/guides/comparison/).

**Does a quiet run prove the game is secure?** No. It means the analyzer found no shape it
reports. The [limitations guide](https://xopoiii.github.io/Plut/guides/limitations/) lists
what it deliberately leaves alone.

**Does it support Roblox Studio and place files?** Yes. `plut studio` reads an open place
through Studio's MCP server. `plut place game.rbxl` reads `.rbxl`, `.rbxlx`, `.rbxm` and
`.rbxmx` files without Studio or Rojo.

**What output formats are supported?** Human, JSON, SARIF 2.1.0, Markdown and an SVG
badge, plus a baseline file for adopting it on a legacy codebase.

**Can I add my own rules?** Yes. Put Luau files in `.plut/rules/`; they run through
`luneblox` and report through the same output path.

**How do I use it in CI?** Use the composite action `XopoIII/Plut@v2.29.0`, or run the
binary with `--format sarif`. The step fails when a finding is at or above the deny level.

**Is it free and open source?** Yes, licensed under MIT or Apache-2.0.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted for
inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed
as above, without any additional terms or conditions.
