---
title: Custom rules
description: Write project-specific checks in Luau and run them with the built-in scan.
---

A custom rule is a Luau file that inspects each source file and returns findings in the
same shape as a built-in rule. The rules live with the project and run on every scan.

Custom rules are additive. They use their own IDs, they appear in human, JSON and SARIF
output, and they obey the same exit codes and baseline as the built-in catalog.

## Declarative TOML rules (no runtime required)

For lightweight pattern checks that do not need a Luau runtime, drop a `*.toml` file into
`.plut/rules/`. Declarative TOML rules run directly inside Plut on Linux, macOS and Windows
with zero external dependencies:

```toml
# .plut/rules/no-debug-print.toml
id = "C100"
severity = "warning"
confidence = "high"
contexts = ["client"]
message = "client code must not call print"
help = "Use the project logger instead."
match_calls = ["print", "warn"]
# Optional: match_identifiers = ["_G"], match_strings = ["http://localhost"]
```

## Install the runtime (for Luau rules)

Custom rules are executed by `luneblox`, the same Luau runtime the toolchain uses for
scripts and CI helpers. It is not embedded in the analyzer; the analyzer starts it once
per project when a rules directory has at least one file.

```sh
rokit install
```

`rokit.toml` in a project that uses custom rules should list it:

```toml
[tools]
luneblox = "XopoIII/LuneBlox@0.14.0"
```

A project without custom rules never needs the runtime. Token rules work with 0.13.0;
AST rules require 0.14.0 or newer.

## Add a rule

Rules are `*.luau` files in `.plut/rules/`, next to the project root. Commit this
directory: it is source code, not cache. Ignore the generated sourcemap instead.

```sh
.plut/*.sourcemap.json
```

The simplest useful rule:

```lua
-- .plut/rules/no_print.luau
return {
	id = "C001",
	name = "no-print",
	summary = "Client code must not print.",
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
					help = "use the project logger",
				})
			end
		end
		return findings
	end,
}
```

`plut .` now reports it:

```text
warning[C001] src/Hud.client.luau:8:2
  client code must not print
  help: use the project logger
```

## Rule fields

| Field | Required | Meaning |
| --- | --- | --- |
| `id` | yes | A unique ID matching `^[A-Za-z][A-Za-z0-9_]*$`. A built-in `GB` number is rejected. |
| `check` | yes | `function(file, api)` returning a list of findings or `nil`. |
| `severity` | no | `info`, `warning` or `error`; `warning` by default. |
| `confidence` | no | `low`, `medium` or `high`; `medium` by default. |
| `cwe` | no | A positive CWE number attached to each finding. |
| `contexts` | no | A list of `server`, `client`, `shared`, `unknown`; all four by default. |
| `targets` | no | A list of `roblox`, `lute`, `luneblox`, `bare`; all by default. |
| `requires` | no | `ast` and/or `taint`; the rule is skipped with a note when unavailable. |
| `name` | no | A short name for documentation; the file name is the default. |
| `summary` | no | One sentence describing the rule. |

## What a rule receives

`file` describes one analyzed Luau file:

| Field | Meaning |
| --- | --- |
| `path` | Absolute path on disk. |
| `relative` | Path relative to the project root, as it appears in reports. |
| `context` | `server`, `client`, `shared` or `unknown`. |
| `source` | The whole file as a string. |

`api` provides the small helpers a token rule needs. Results are cached per file.

- `api.tokens(file)` returns significant tokens in source order. Each token has `kind`
  (`name`, `keyword`, `number`, `string` or `symbol`), `text`, `line` and `column`.
  Comments and whitespace are not tokens, so a commented-out `print` does not match.
- `api.lines(file)` returns the file split into lines.
- `api.ast(file)` returns the AST from `luau.parse`, or `nil` when unavailable. It is
  cached per file.
- `api.taint(file)` returns `{ handlers, bindings }` for the file.
- `api.is_tainted(value)` returns `(boolean, fact?)`; `value` is an AST node or a binding
  name.
- `api.capabilities` is `{ ast = boolean, taint = boolean, astVersion = number }`.
- `api.call_name(node)` returns the syntactic call name.
- `api.offset(file, line, column)` converts a 1-based line/column to a byte offset.

The token lexer understands Luau strings, long strings, long comments, numeric suffixes,
and the operators the language uses, including compound assignment. It is a lexical view,
not a parser: it does not build an AST, resolve names or follow a value across functions.
Use `api.ast(file)` when a rule needs the parsed tree.

## AST rules

Custom rules run on LuneBlox. LuneBlox 0.14.0 and newer expose `luau.parse`, a lossless
AST with stable node kinds, byte spans, line/column positions, source text and parent/child
links. A rule that needs syntax should declare `requires = { "ast" }`.

```lua
-- .plut/rules/no_tainted_print.luau
return {
	id = "C100",
	severity = "error",
	confidence = "high",
	requires = { "ast", "taint" },
	check = function(file, api)
		local ast = api.ast(file)
		if not ast then
			return nil
		end

		local findings = {}
		for _, call in ast:findAll(function(node)
			return node.kind == "FunctionCall" and node.name == "print"
		end) do
			local args = call:arguments()
			if args and args[1] and api.is_tainted(args[1]) then
				table.insert(findings, {
					line = call.line,
					column = call.column,
					message = "client-controlled data reaches print",
				})
			end
		end
		return findings
	end,
}
```

`api.ast(file)` returns `nil` when the runtime is too old or the file does not parse. Rules
with `requires = { "ast" }` are skipped with a note instead of failing.

## Taint facts

The taint engine remains in Plut. For each file, Plut sends the custom-rule runner a compact
set of facts: handlers, their client-controlled parameters, and bindings that are tainted at
a statement. `api.is_tainted(nodeOrName)` queries those facts. `api.taint(file)` returns the
raw table when a rule needs more detail.

Facts are per-file. Cross-module summaries are not part of this API yet.

## What a rule returns

A finding is a table with:

| Field | Required | Meaning |
| --- | --- | --- |
| `line` | yes | A one-based line number. |
| `column` | no | A one-based byte column; `1` by default. |
| `message` | yes | The sentence shown next to the rule ID. |
| `help` | no | A suggested fix. |

The rule's ID and severity are attached automatically. A finding past the end of a line or
file is clamped so its baseline fingerprint stays stable.

## Turning a rule on and off

Custom rules are on when the file is present. The same `[rules]` table works for them:

```toml
[rules]
C001 = "off"
```

`PLUT_ALL_RULES=1` does not change custom rules: it measures the built-in catalog.

## Scaffold, check and test

The `plut rules` commands cover the authoring loop. They use the same runtime and protocol
as a scan, so a rule that passes here is the rule a scan runs.

```sh
# Create .plut/rules/no-print.luau and no-print.test/ in one step.
plut rules new C001 --name "No Print" --fixture

# Load and validate every rule without analyzing project files.
plut rules check
plut rules check .plut/rules/no-print.luau --format json
```

`rules new` accepts `--template token|ast|taint`, refuses to overwrite an existing file,
and rejects a built-in `GB` id. Without `--dir` it writes to `[custom].dir`.

`rules check` reports each rule id, name and severity, the runtime capabilities, and every
load or validation error. It exits `0` when every rule loads, `1` when one does not, and
`2` when the runtime cannot start.

## Fixtures

A fixture directory sits next to a rule and is named after it: `no-print.luau` is tested
by `no-print.test/`. Each `*.luau` file there is one input; the file name sets the run
context, so `Shop.client.luau` is client code. `expected.json` lists the findings the rule
must produce:

```json
[
  {
    "rule": "C001",
    "file": "input.luau",
    "line": 1,
    "column": 1,
    "message": "replace print with the project logger",
    "severity": "warning",
    "confidence": "medium"
  }
]
```

```sh
plut rules test
plut rules test --update
```

`rules test` runs each rule against its fixtures and compares the findings. `--update`
rewrites `expected.json` from the current output; review the diff before committing it. A
rule that throws fails the test instead of reporting a quiet pass.

## Rule packs

`[custom] include` adds rule directories beside the project's own `.plut/rules`:

```toml
[custom]
dir = ".plut/rules"
include = ["vendor/rules"]
```

Use it for a vendored pack. Add the pack as a git submodule or copy it in, so the checked-in
commit is the lock: Plut does not download rule packs. `plut rules check` validates the main
rules and the pack together, and `plut rules test` runs their fixtures.

A rule pack is executable code. There is no sandbox: a rule runs with the permissions of the
user who starts the scan. Treat a pack like a build script - review it, pin it, and do not
run one you have not read.

## API stability

The runner and the analyzer speak protocol `2`. The manifest carries the protocol and the
runtime capabilities (`ast`, `taint`), and the analyzer refuses a runner that reports a
different protocol instead of guessing at the shape. The rule table fields and the
`api.tokens`, `api.lines`, `api.ast`, `api.taint`, `api.is_tainted`, `api.capabilities`
and `api.offset` helpers are the stable surface; a rule that needs more declares it in
`requires`.

## Failure behavior

The analyzer runs the rules once per project and keeps going:

- a rule file that does not compile or returns the wrong shape is reported on stderr and
  skipped;
- a rule that throws is reported and skipped for that file;
- a duplicate ID is reported and the later file is skipped;
- a missing runtime is a note, not a scan failure; `plut rules check` and `plut rules test`
  exit `2` instead, because the rule cannot be loaded at all;
- a run that exceeds `[custom] timeout` is stopped.

Custom rules are project code. They run with the permissions of the user who starts the
scan, so review a rule the same way you review a build script. `plut --no-custom-rules`
skips them for one run, which is the safe choice for a checkout you do not trust.

## Configuration

```toml
[custom]
# Rule directory, relative to the project root.
dir = ".plut/rules"

# Extra rule directories, such as a vendored rule pack.
include = ["vendor/rules"]

# Runtime binary on PATH.
runtime = "luneblox"

# Seconds before a run is stopped.
timeout = 60
```

## Limits

- Rules see one file at a time. Cross-module flow is the built-in `GB103` engine, not a
  custom rule.
- Rules run after the built-in scan. They cannot suppress a built-in finding.
- `plut metrics --hotspots` scores built-in findings only; a custom finding still
  appears in the normal scan.
- Token helpers are lexical. For syntax-aware checks, use `api.ast(file)` with
  `requires = { "ast" }`; a rule that needs project-wide flow still belongs in the
  built-in Rust catalog.
