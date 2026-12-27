# Changelog

## v2.29.0 - 2026-12-27

### Added

- **Ten new Roblox exploit rules (`GB121`–`GB130`)**:
  - `GB121` (`client-url-reaches-http-service`): SSRF and arbitrary URLs flowing from a client
    into `HttpService:GetAsync`, `PostAsync` or `RequestAsync`.
  - `GB122` (`untrusted-teleport-data`): `player:GetJoinData().TeleportData` committed directly
    to authoritative state without server-side re-verification.
  - `GB123` (`unauthenticated-privileged-remote`): remote handlers calling `BanAsync`,
    `UnbanAsync`, `MessagingService:PublishAsync`, `InsertService:LoadAsset` or kicking another
    player without a server-side caller authorization check.
  - `GB124` (`negative-quantity-economy-exploit`): client-controlled quantities subtracted from
    currency/state without a positive bound (`> 0`), including handlers guarded only by `typeof`.
  - `GB125` (`unvalidated-network-ownership`): `SetNetworkOwner` called on a client-selected
    part or with a client-selected target player.
  - `GB126` (`datastore-read-modify-write-race`): `DataStore:GetAsync` followed by `SetAsync`
    instead of atomic `UpdateAsync` (opt-in; enabled in `--profile audit` and `--profile economy`).
  - `GB127` (`unreliable-remote-mutates-state`): `UnreliableRemoteEvent` handlers mutating
    authoritative or persistent state.
  - `GB128` (`unvalidated-prompt-or-click-distance`): `ProximityPrompt.Triggered` and
    `ClickDetector.MouseClick` reward handlers missing distance or cooldown checks (opt-in;
    enabled in `--profile audit`).
  - `GB129` (`client-controls-tag-or-attribute-privilege`): client-controlled `CollectionService:AddTag`
    names, `SetAttribute` keys, or privileged/currency attribute values.
  - `GB130` (`memorystore-unvalidated-client-data`): unvalidated client values written into
    cross-server `MemoryStoreService` maps or queues.
- **Backdoor 2.0 (`GB205`–`GB210`) & Place/Project Audit (`GB601`–`GB605`)**:
  - `GB205` (`external-asset-id-require`) with `[rule.GB205] allowed_asset_ids`, `GB206`
    (`insert-service-external-asset`), `GB207` (`obfuscated-or-encoded-payload` covering Luraph,
    MoonSec, IronBrew, Prometheus, PSU, `string.char`/`string.reverse`/`getfenv()[...]`), `GB208`
    (`hidden-offscreen-code`), `GB209` (`webhook-or-exfiltration-url`) and `GB210`
    (`runtime-script-injection`).
  - `GB601` (`loadstring-enabled-in-place`) for `.rbxl`/`.rbxlx` and `default.project.json`,
    `GB602` (`server-script-in-replicated-container`), `GB603` (`disabled-script-contains-backdoor`)
    with `plut place --include-disabled`, `GB604` (`orphaned-remote-handler`) and `GB605`
    (`datastore-missing-bind-to-close`).
- **Scan profiles (`--profile ci|audit|backdoor|economy|strict`)** on `plut`, `plut place` and
  `plut studio`.
- **Attack surface mapper (`plut surface`)** with `human`, `markdown` and `json` output listing
  detected frameworks, remote handlers, visible guards, receipt handlers, HTTP calls, DataStore
  and MemoryStore writes, and prompt triggers.
- **Zero-config Roblox framework detection** for Knit (`Service.Client:Method(player, ...)`),
  Flamework, ByteNet (`player:2`), Zap, BridgeNet2, Warp, Red, RbxNet and vendored
  ProfileStore/ProfileService/Lapis (including `.rbxl` scans without `wally.toml`).
- **Self-contained `--format html` report** with client-side filtering, CWE links and
  source-to-sink traces.
- **Declarative custom rules (`.plut/rules/*.toml`)** running natively with zero external
  runtime required alongside `.luau` custom rules.
- **Expanded `--fix` patches** covering `GB304` (`safe`), `GB106`, `GB110`, `GB114`, `GB124`
  and `GB403` (`review`).
- **Expanded `secrets.rs`** recognizing `.ROBLOSECURITY`, Discord/Hyra/Lewisakura/Telegram
  webhook URLs, PEM private keys, `glpat-`, `whsec_`, `rk_live_`, `npm_` and `sbp_`.

### Changed

- Graduated seven zero-FP security rules to default-on (`GB106`, `GB110`, `GB113`, `GB119`,
  `GB203`, `GB309`, `GB906`) after measuring across real Roblox projects.
- `plut-taint` now handles `:Once` and `:ConnectParallel` remote connections and tracks
  `PositiveBound`, `Integer`, `Authorized`, `UrlAllowlist` and `math.clamp`/`math.floor`
  sanitizer facts.

## v2.28.0 - 2026-12-25

### Added

- `GB310` (`purchase-finished-trusted`): reports a server `Prompt*PurchaseFinished` handler that
  grants state, a subscription prompt handler that grants without verifying the subscription,
  and a client purchase-finished handler that forwards a purchase claim to the server over a
  remote. A server-side `PromptGamePassPurchaseFinished` handler that checks `wasPurchased` is
  allowed, as documented by Roblox.
- `GB311` (`client-reported-purchase-grant`): project-level rule that joins a client
  `Prompt*PurchaseFinished` handler firing a remote with the server `OnServerEvent` /
  `OnServerInvoke` handler that grants from it without a server-side purchase check.
- `GB309` and `GB903` now also understand `MarketplaceService:BindReceiptHandler(...)`
  callbacks, including named callbacks, alongside `ProcessReceipt`.

### Fixed

- Remote handlers accepting varargs (`function(player, ...)`) are now analyzed. The varargs
  binding is a client-controlled source in the shared taint engine and in the handler rules
  (`GB101`, `GB105`, `GB109`, ...): `local amount = ...`, `select(1, ...)`, `{...}`, multi-name
  locals (`local action, index = ...`) and forwarding `...` into local functions keep the taint.
  `select("#", ...)` is the argument count and neither taints the value nor marks the varargs
  as checked.
- Local functions whose every returned value is clean or checked by a guard (`readAmount`,
  `validateAim`, ...) are recognized as validators, so validated varargs flows do not produce
  false positives.
- `plut trace` lists `...` in handler parameters and `plut trace --stats` counts vararg handlers
  as having a client argument.

## v2.27.0 - 2026-12-25

### Added

- Remote wrapper inference now follows callback forwarding through `task.spawn`,
  `task.defer`, `task.delay` and `pcall`, and through simple local helpers (`local cb =
  callback`, `local function forward(...) ... end`, `local forward = function(...) ... end`).
  The callback and player shape matches a direct `Connect(callback)`, with `task.delay`
  skipping its delay argument, so handler rules report these wrappers without config.
- Generated wrapper-shape tests cover the forwarding calls, callback argument position,
  player position and no-player callbacks, along with unknown schedulers and non-remote
  signals.

## v2.26.1 - 2026-12-25

### Fixed

- Wrapper inference now recognizes a forwarding closure that passes `...` to the callback,
  such as `Connect(function(player, ...) callback(player, ...) end)`. The callback's own
  named parameters keep the same shape as a direct `Connect(callback)`, so `GB101` and the
  other handler rules report the wrapper call without `[taint] handlers`.

## v2.26.0 - 2026-12-25

### Added

- Remote wrapper inference: the project scan inspects exported module functions and
  detects a callback parameter passed to `OnServerEvent:Connect`, `:Once` or
  `OnServerInvoke =`, directly or through a simple forwarding closure. Calls to that
  wrapper then seed the callback as a remote handler with the inferred callback argument
  position and player parameter shape, without a `[taint] handlers` entry.
- `plut trace` and `plut trace --stats` include inferred wrapper handlers alongside direct
  and configured handlers.

## v2.25.0 - 2026-12-25

### Added

- `GB503` `fragile-client-detection` now reports `gcinfo()` and `collectgarbage()` heap
  samples in a file that also calls `Kick`, and recognizes executor-only services through
  `GetService`, `:IsA` and `.ClassName` probes in addition to `FindService`.
- A [Reviewing a client-side anti-cheat script](https://xopoiii.github.io/Plut/guides/reviewing-client-anticheat/)
  guide covers the fragile client signals, the server end of a detection remote and what
  belongs on the server. The client-side anti-cheat blog post links to it and covers
  obfuscation, weak-table checks and executor-service probes.

## v2.24.0 - 2026-12-25

### Added

- `[taint] handlers` accepts optional `:callback:N` and `:player:N` selectors, so a
  wrapper can pass its callback in any argument position and can hide the player or
  place it at another callback parameter. `player:0` means the callback has no player
  parameter and every parameter is client-controlled. A plain dotted name keeps the
  previous default: last argument is the callback, first parameter is the player.
- `plut_taint::HandlerShape` and `CallModel::with_handler_shape` expose the same shape
  to library callers and custom rules.

## v2.23.0 - 2026-12-25

### Added

- Project-resolved handler bodies in the token-based rules: `GB101`, `GB105`, `GB107`,
  `GB109`, `GB905` and `GB906` now analyze a named handler whose body lives in a required
  module (`Remote.OnServerEvent:Connect(Handlers.onValue)`). `GB103` and `GB113` follow
  the same named targets and configured wrapper calls into the modules they call.
- `[taint] handlers` now feeds every handler-based rule. A callback passed to a wrapper
  call such as `Net.Register("buy", function(player, price) ... end)` is treated as a
  server handler with the first parameter as the player and the rest as client data, for
  a function literal, a same-file named function or a function on a required module.
- A [Remote wrappers](https://xopoiii.github.io/Plut/guides/wrappers/) guide documents the
  wrapper registration call, the required callback shape, `plut trace` verification and
  the limits.

## v2.22.1 - 2026-12-24

### Fixed

- SARIF result and code-flow regions now use schema-defined `byteOffset`/`byteLength`
  instead of `startOffset`/`endOffset`, so a trace-bearing SARIF log validates against the
  SARIF 2.1.0 schema.

## v2.22.0 - 2026-12-24

### Fixed

- Project helper return summaries depend on the parameter: a clean argument of a
  function that returns another parameter no longer inherits taint from a different call
  site.
- `x:IsA("Instance")` no longer counts as a class guard: only a non-empty literal class
  other than the root `Instance` narrows the value, so a trivial check no longer hides
  `GB111`.

### Added

- `[taint]` accepts `handlers` (a project callback registration), `sources` (a call that
  returns client-controlled data) and `propagators` (a call that writes taint into its
  result, an argument or a method receiver). `plut trace --models` prints every key, and
  the model runs through the taint engine and the project pass.
- A pinned Roblox API table (`crates/plut-rules/data/roblox-api.tsv`, generated from the
  pinned API dump) backs service lookup in `require` path resolution and class hierarchy
  checks, replacing the hand-maintained service list.
- The paired mutation suite covers `GB119`, `GB906`, `GB120` and the `GB111` class check,
  and a scheduled `cargo-mutants` job reports surviving `plut-taint` mutants as an
  artifact without gating pull requests.
- `plut triage add --rule <ID>` records the rule on a decision, and
  `plut precision --triage plut-triage.json` turns `accepted-risk` and `false-positive`
  decisions into the same per-rule precision table as `--labels` (entries without a rule are
  skipped with a note). Triage files from older versions still load.
- `plut metrics` reports cognitive complexity, nesting depth and function length per
  function, and `--max-cognitive N` fails when a function exceeds the threshold. The JSON
  document adds `cognitive`, `nesting`, `length` and `summary.max_cognitive` (additive).
- Taint is tracked per table field for table constructors and for writes with a dynamic
  index key (`bucket[id] = value`); a clean sibling field stays clean when another field
  is tainted.
- `plut lsp` resolves open buffers through the cached project model and `plut.toml`, applies
  inline suppressions to unsaved buffers, and reloads config/project data on save. The
  workspace scan applies the same suppression, triage and baseline filters as the CLI.
- `plut mcp` applies inline suppressions, `plut-triage.json` and `plut-baseline.json`
  like the command line and reports their counts; `plut_scan` accepts an optional
  `config` path. New tools: `plut_explain_rule` and `plut_trace`.
- SARIF rules carry `security-severity`, and `--sarif-category <ID>` sets
  `automationDetails.id`. `--show-suppressed` and `--show-triaged` with `--format sarif`
  include hidden findings with a `suppressions` entry and the recorded reason. The CI
  schema check now validates a trace-bearing and fix-bearing SARIF document.

## v2.21.0 - 2026-12-19

### Added

- `GB101` treats `Players:BanAsync` and `Players:UnbanAsync` as authoritative calls, so a
  client-controlled ban target or reason is reported. `plut trace` counts them as modeled
  sinks too.

## v2.20.0 - 2026-12-19

### Added

- `GB120` reports a client-controlled value that reaches a call the project declared
  in `[taint]`. A selector is `Name`, `Name:param:N` (one-based) or `Name:return`, and
  `[taint]` has `sinks` and `sanitizers`. `plut trace --models` prints the effective
  model, and an invalid selector fails at load instead of being ignored.
- A finding can carry its source-to-sink `trace`. The human output shows a compact
  path, JSON exports it, SARIF emits it as `codeFlows`, and the agent prompt lists it.
- `--diff-base REV` keeps only the findings in files changed since a git revision,
  including untracked files; `--exit-zero` reports without failing the run.
- `plut triage` records a reviewed decision per finding fingerprint (`accepted-risk`
  or `false-positive`) with a reason, an owner and an expiry. An expired entry stops
  hiding its finding. JSON findings carry the `fingerprint` the file is keyed by.
- `--format gitlab`, `codeclimate`, `junit` and `sonarqube`. SARIF carries the
  machine-applicable edits as `fixes`.
- `plut lsp` answers hover (rule, severity and the documentation link) and code
  actions (the attached edits, labelled `safe`, `migration` or `review`).
- `--no-custom-rules` skips project rule code for a checkout you do not trust, and
  `--no-cache` disables the per-file cache.
- A rule-pack guide and an example pack under `examples/rule-pack/`.

### Changed

- The per-file analysis runs in parallel and is cached under `.plut/cache`, keyed by
  the Plut version, the enabled rules, the effective configuration and the source
  bytes. On the maintainer's projects the scan is about twice as fast.

### Fixed

- The statement after a numeric or generic `for` was unreachable in the control-flow
  graph, so a loop's effect never reached the code after it.

## v2.19.0 - 2026-12-16

### Added

- `GB119` reports client text that reaches another player without a `TextService`
  filter: a broadcast, a chat message or a server-visible `.Text` write. The rule
  follows text across `require`, treats the `TextFilterResult` methods as the
  sanitizer, and is opt-in until it is measured on the corpus.
- `plut trace` shows the `FilteredText` sanitizer, so a filtered text binding and a
  missing filter are visible in the handler trace.

## v2.18.1 - 2026-12-14

### Changed

- The dependency tree is refreshed to the latest compatible releases (`ahash`, `cc`,
  `cpufeatures`, `find-msvc-tools` and `indexmap`).

## v2.18.0 - 2026-12-12

### Added

- The human output is coloured on a terminal: findings, the summary line, `--list-rules`,
  `--explain`, `--print-context`, `plut trace`, `plut metrics` and the `plut rules`
  tools share one Plut-blue visual language. The palette follows the terminal's colour
  depth, darkens on a light background, and leaves a pipe, a log file or `NO_COLOR`
  without escape codes; the Windows console is adapted to natively, including consoles
  without ANSI support.
- `plut trace --no-generate` skips `rojo sourcemap` and uses only what is on disk, like
  the other commands that read a project.
- The README and the quick start show a recorded CLI demo of the bundled vulnerable shop.

## v2.17.0 - 2026-12-11

### Added

- `--ruleset backdoor` is an alias for the `code-execution` family, so the four backdoor
  rules are one name away from the question a developer asks. The
  [backdoors guide](https://xopoiii.github.io/Plut/guides/backdoors/) explains what each
  one catches and what static analysis cannot see.
- The [VS Code extension](https://github.com/XopoIII/vscode-plut) is documented in the
  [editor guide](https://xopoiii.github.io/Plut/guides/editor/): install from the release
  `.vsix`, binary resolution and the settings.

### Fixed

- `plut lsp` no longer advertises pull diagnostics it does not implement. A client that
  trusted the capability called `textDocument/diagnostic` and received nothing. The
  initialize result also carries `serverInfo` at the top level, where the protocol puts it.
- Diagnostic ranges from `plut lsp` are UTF-16 code units, so a line with an emoji or a
  comment outside ASCII no longer shifts the underline.

## v2.16.1 - 2026-12-09

### Fixed

- The composite action metadata parses for GitHub Marketplace: the description no
  longer contains an unquoted `: `, which made the "Release Action" section disappear.

## v2.16.0 - 2026-12-09

### Added

- `plut rules new` scaffolds a custom rule from a token, AST or taint template, with an
  optional fixture directory.
- `plut rules check` loads and validates every custom rule without scanning the project,
  in human or JSON form.
- `plut rules test` runs each rule against `*.test/` fixtures and compares the findings to
  `expected.json`; `--update` rewrites the expectation.
- `[custom] include` adds vendored rule directories, so a rule pack is checked and tested
  with the project's own rules.
- The custom-rule runner reports its protocol version, and the analyzer refuses a runner
  that speaks a different one instead of interpreting an unknown shape.

## v2.15.0 - 2026-12-08

### Added

- `--ruleset NAME` narrows a run to a rule family, and `--list-rules` / `--explain` print
  each rule's category. The families are the documentation groups, defined once in
  `plut_rules::Category`.
- `--list-rules --format json` prints the catalog as a document, and the docs sidebar is
  generated from it; a test fails when `docs/src/rule-catalog.json` is stale.
- `plut precision --labels FILE` reports per-rule precision with the checked and confirmed
  counts and a Wilson 95% interval; `--format human|markdown|json` and `--min-checked N`
  shape the table.
- Every rule that describes a weakness carries a CWE, and SARIF emits a CWE taxonomy
  with rule relationships and result taxa.
- `--format prompt` renders the findings as one Markdown prompt for a coding agent,
  with the exploit scenario, the remediation and any machine-applicable edit.

### Fixed

- A return summary resolves per file: a helper name declared in several files is no
  longer joined across unrelated functions, which could hide a tainted return or invent
  one. A name declared once stays global; a duplicated name is dropped outside its file.
- A baseline entry matches on the normalized source line, so an edit above a finding no
  longer unfreezes it. A v1 baseline still matches on the span.
- SARIF results carry `partialFingerprints` and `ruleIndex`, so GitHub code scanning keeps
  an alert attached across unrelated edits.

## v2.14.0 - 2026-12-07

### Added

- Compiled output is analyzed: a roblox-ts project and a Haxe for Roblox project ship
  as examples, with tests on the generated Luau and a compiled-output guide.

### Changed

- `GB118` is on by default. It passed its 31-project corpus and produced no findings on
  the full precision corpus with every rule enabled.
- `GB101` follows a server event stored in a local:
  `local signal = Remote.OnServerEvent` then `signal:Connect(...)`.

### Fixed

- The `GB101` message names the client value, not the write target, when a compound
  write expands (`coins.Value = coins.Value - price` reported `coins`).

## v2.13.3 - 2026-12-06

### Fixed

- A suppression comment reads only rule IDs: prose beside an ID no longer breaks it
  (`-- plut-ignore-file GB401: reviewed` used to match nothing), a reason may follow
  the IDs after `--`, and prose without an ID suppresses nothing instead of every rule.

## v2.13.2 - 2026-12-06

### Fixed

- `GB403` reports only a statement-level `pcall`: a result assigned on the following
  line is no longer a finding.
- `[run] exclude` adds to the built-in excludes instead of replacing them;
  `exclude_defaults = false` is the explicit escape hatch.
- An unknown `--tests` or `--skips` ID is a usage error (exit `3`) instead of silently
  turning every rule off.
- An explicitly passed `--baseline FILE` must exist; only the default
  `plut-baseline.json` is optional.

## v2.13.1 - 2026-12-06

### Fixed

- A dot-call sink such as `Wire.Collected.Fire` is recognized by its last path segment;
  `cn` coverage moves from 0/61 to 4/61.

## v2.13.0 - 2026-12-06

### Added

- `[trace] sinks` adds project-specific authoritative calls to the coverage summary;
  `plut trace --config FILE` reads an explicit configuration, and
  `plut_rules::is_modeled_sink_with` exposes the same match.

## v2.12.0 - 2026-12-06

### Added

- `plut_rules::trust_boundary_coverage`, `Coverage` and `is_modeled_sink`: the
  cross-module coverage engine used by `plut trace --stats`.
- Four recent game projects in the precision corpus (54 total) and the
  `pajarock/Apocalypse-Tycoon` `GB101` positive in the vulnerable corpus (12 of 12).
- Two confirmed public positives in the vulnerable corpus: `GB103` in
  `joaozitoito/1_million_brainrot` (a client product id reaches `PromptProductPurchase`
  through a module) and `GB906` in `Hingdragon417/ecocrashed-game` (a client onboarding
  step is written into the saved profile). The vulnerable corpus is now 12 of 12.

### Changed

- `plut trace --stats` follows the project call graph through `require`, local functions
  and dispatchers instead of counting only the handler body. The modeled sink list now
  covers `Prompt*`, `Fire`, `FireClient`, `SetAttribute`, `Kick`, `MoveTo`, `PivotTo`
  and `SetNetworkOwner`.

### Fixed

- The scheduled parse-parity job installs Rokit tools with `--no-trust-check`, so the
  runner can install `luau-lsp` non-interactively.

## v2.11.1 - 2026-12-06

Release hardening and parser parity.

### Added

- `scripts/parse-parity.sh` compares `full_moon` with the official Luau parser on the
  fetched corpora. A file the official parser accepts and `full_moon` rejects fails the
  script. A scheduled CI job runs it weekly and on demand.
- A docs test enforces a rule page with a rendered finding example for every built-in
  rule.

### Changed

- A command-line usage error now exits `3`, matching the documented contract; `--help`
  and `--version` still exit `0`.
- The release workflow runs the workspace tests before creating the release or
  publishing a crate.

## v2.11.0 - 2026-12-06

Ownership precision, plain-tree contexts, and standalone source seeding.

### Added

- `[project] contexts = "suffixes" | "paths"` and `--contexts`. A plain Roblox tree
  without a Rojo project can opt into `ServerScriptService`, `src/server`, `src/client`
  and `src/shared` for run context. The default stays `suffixes`, so a LuneBlox or Lute
  tree is not treated as a Roblox game by accident.
- The key that selected a server instance carries an `OwnerKey` fact when the instance
  passes an ownership check. A callee that looks the same object up again from the key
  stays quiet; a check on a different object does not suppress it.
- LuneBlox semantics cover `fs.writeDir`, `fs.isFile`, `fs.isDir`, `net.socket`,
  `net.http.request`, `net.ws.connect`, `net.tcp.connect`, `net.http.serve`,
  `stdio.readLine`, `stdio.readToEnd`, `serde.decompress` and `stdio.ewrite`.
- `plut trace --stats` prints trust-boundary coverage: handlers, handlers with a client
  argument, handlers with a tainted argument, handlers reaching a modeled sink, and the
  ratio.

### Changed

- `GB117` reads the built-in `Owner` comparison from the control-flow state at the first
  action, so a check on a sibling branch no longer suppresses the finding. The
  configured markers (`vehicleTokens`, `IsDescendantOf`) stay lexical.
- The control-flow transfer treats `assert(condition)` as applying the condition's true
  facts on the continuing path, so an assertion is a sanitizer for the code after it.

### Fixed

- Simulated standalone sources (`process.args`, `process.env`) no longer taint their
  parent namespace, so `process.cwd()` and `process.execPath()` stay clean. This removed
  seven false positives from the Lute corpus without changing a rule default.
- The corpus scripts pass `--target roblox --contexts paths` explicitly. A plain tree
  has defaulted to the `bare` target since 2.4, so `gb118-report.sh`,
  `corpus-report.sh` and `vulnerable-report.sh` were skipping the Roblox rules on
  directories without a sourcemap. The expected counts were measured before the target
  split. `corpus-report.sh` also no longer counts the standalone corpus as a precision
  project.
- A caller's ownership check now protects a callee only when every path to the call
  carries it. A check on a sibling branch, or after the call, no longer suppresses the
  finding.
- Sanitizer facts are copied from the caller argument to the callee parameter for
  non-closure calls. The copy previously read the empty callee state, so `Owner`,
  `IsDescendantOf` and the other facts were lost across a call.

## v2.10.0 - 2026-12-05

Semantics overrides and report metadata.

### Added

- `[semantics.luneblox]` and `[semantics.lute]` add sources, source calls, command, path,
  URL and log sinks, and sanitizers to the built-in tables.
- `Finding` now carries `namespace` (`gb`, `luneblox`, `lute`, `custom`) and `targets` in
  JSON and SARIF.
- `Rule::check_with` passes the project semantics to a rule without changing the plain
  `check` API.

### Changed

- `TargetMask` lives in `plut-core` and is re-exported by `plut-rules`.
- `plut trace` prints the effective semantics table, including overrides.

## v2.9.0 - 2026-12-05

Trace output for the standalone runtimes.

### Added

- `plut trace` prints the exact source and sink tables for a `luneblox` or `lute` target.
- `plut_rules::semantics_for` and `SemanticsSummary` expose the same tables to embedders.

## v2.8.0 - 2026-12-05

Rule target metadata.

### Changed

- `RuleMeta` now carries `targets`, so every rule declares its runtime applicability next
  to its confidence, CWE and contexts.
- `targets_for` reads that metadata and `enabled_for` uses it directly; the central rule
  ID list is gone.
- No rule IDs, severities, findings or messages changed.

## v2.7.1 - 2026-12-05

Shared taint engine for the standalone runtimes.

### Changed

- LuneBlox and Lute now use one intraprocedural engine. Each runtime supplies only its
  source and sink tables, so the two rule sets cannot drift apart.
- No rule IDs, severities, findings or messages changed.

## v2.7.0 - 2026-12-05

Lute semantics and the LT rules.

### Added

- Lute rules on the `lute` target:
  - `LT001` command injection through `process.run` / `process.system`;
  - `LT002` path traversal through `@std/fs`;
  - `LT003` SSRF through `net.request` / `net.websocket`;
  - `LT004` plaintext HTTP in `net.request` / `net.websocket`;
  - `LT005` secret-shaped values written to the console.
- Lute sources: `process.args`, `process.env`, `io.input`, `fs.readFileToString`,
  `net.request`, `net.websocket` and `json.deserialize`.
- `require("@std/...")` and `require("@lute/...")` are resolved, including aliases.
- Rule docs for every `LT` rule and a Lute section in the outside-Roblox guide.

## v2.6.0 - 2026-12-05

LuneBlox naming for the standalone target and rules.

### Changed

- The runtime target is now `luneblox`; the old `lune` value is no longer accepted.
- `LN001`-`LN005` are now `LNB001`-`LNB005`, with `luneblox-*` rule names.
- Documentation and output refer to LuneBlox. Module specifiers in analyzed code stay
  `@lune/...`, because LuneBlox keeps that namespace for compatibility.

## v2.5.0 - 2026-12-05

Lune semantics and the first standalone runtime rules.

### Added

- Lune rules on the `lune` target:
  - `LN001` command injection through `process.exec` / `process.create`;
  - `LN002` path traversal through the `fs` functions;
  - `LN003` SSRF through `net.request`;
  - `LN004` plaintext HTTP in `net.request`;
  - `LN005` secret-shaped values written to the console.
- Lune sources: `process.args`, `process.env`, `stdio.stdin`, `fs.readFile`,
  `fs.readDir`, `fs.metadata`, `net.request`, `serde.decode`, and the request parameter
  of `net.serve`.
- `require("@lune/...")` is resolved, including aliases such as
  `local f = require("@lune/fs")`.
- Rule docs for every `LN` rule and a guide for analyzing plain Luau and Lune projects.

### Changed

- `LN` rules run only when the project targets `lune`; a plain tree still defaults to
  `bare`.

## v2.4.0 - 2026-12-05

Plain Luau projects and runtime targets.

### Added

- `[project] model = "auto" | "rojo" | "plain"` and `--model`.
- `[project] targets = "auto" | ["roblox", "luneblox", "lute", "bare"]` and repeatable
  `--target`.
- `TargetMask`: generic Luau rules (`GB201`, `GB202`, `GB203`, `GB204`, `GB304`,
  `GB308`, `GB401`, `GB402`, `GB403`) run on any target; Roblox-only rules are skipped
  outside a Roblox target.
- `--list-rules` shows each rule's targets; `--explain` names them.
- `plut init` writes `model = "auto"` and `targets = "auto"`.

### Changed

- In `auto`, a tree without a Rojo project/sourcemap is treated as `plain`.
- In `plain`, only explicit `.server.luau` / `.client.luau` suffixes set the run context;
  directory names such as `src/server` are not guessed.
- A plain tree defaults to the `bare` target, so Roblox rules do not fire on Lune/Lute
  code by accident.
- `GB304` now runs in every context, so it also works on plain Luau.

## v2.3.0 - 2026-12-05

Bandit-style adoption features: inline suppression, rule selection and discovery,
confidence thresholds, and SARIF rule metadata.

### Added

- `-- nosec` and `-- plut-ignore` inline suppression, with optional rule IDs;
  `-- plut-ignore-next-line` and `-- plut-ignore-file`. `GB000` is never suppressed.
  `--show-suppressed` prints what was removed.
- `--tests ID,ID` and `--skips ID,ID` on the command line.
- `--min-confidence low|medium|high`.
- `--list-rules` and `--explain ID`.
- `plut init` creates a minimal `plut.toml` and `.plut/rules/`.
- Confidence and CWE on every built-in rule; SARIF `tool.driver.rules` now carries rule
  names, summaries, help URLs, default levels, confidence and CWE.
- JSON schema 2 adds confidence and CWE to findings.

### Changed

- The human summary reports suppressed findings separately.

## v2.2.0 - 2026-12-05

Custom rules get an AST and taint facts, and findings carry a confidence and CWE.

### Added

- `luau.parse`-based AST access for custom rules through `api.ast(file)` on LuneBlox
  0.14.0 and newer. The AST exposes stable node kinds, byte spans, line/column
  positions, source text, parent/children links, call names and call arguments.
- Per-file taint facts in the custom-rule manifest: handlers, client-controlled
  parameters and tainted bindings. Rules query them with `api.is_tainted(value)`.
- Rule fields `confidence`, `cwe`, `targets` and `requires`; rules that need an
  unavailable capability are skipped with a note.
- `Finding.confidence` and `Finding.cwe`, serialized in JSON and passed through the
  same report path as built-in findings.

### Changed

- The custom-rule manifest is protocol 2 and includes `runtime`, `model`, `targets`
  and per-file `taint` facts.
- Token rules keep working unchanged; `api.tokens` and `api.lines` are deprecated
  in the docs but not removed.

## v2.1.2 - 2026-12-05

A patch release for the self-owned lookup-key precision fix and a wider measurement pass:
four new GB118 public positives, two GB117 vehicle frameworks outside A-Chassis, and
fourteen small games in the precision corpus.


### Added

- Four GB118 public positives (`metauni/metauniOS`, `EveryoneDestroysTheWorld/stage-maker`,
  `orangeydev/Shovel-Champions`, `sakurafluff/code-base`) and the `Kynn274/RobloxLua`
  negative; the GB118 corpus is now 31 projects (5 positives, 19 negatives, 7 edges).
- Two GB117 projects outside A-Chassis: `Ransomwave/BetterChassis` (positive) and
  `Hohojae7/MotoRig` (negative); the corpus is now 17 projects (13 positives, 4 negatives).
- Fourteen small game projects in the precision corpus; the `c` tier is now 23 projects.

### Fixed

- A self-owned lookup key keeps its ownership when it is passed as a call argument:
  `pets:FindFirstChild(player.Name):FindFirstChild(petName):Destroy()` is quiet. The
  argument fold started at `Clean`, and joining `Clean` dropped the `SELF_OWNED_MUST`
  fact before the lookup saw it.

## v2.1.1 - 2026-12-05

A patch release for the post-2.1.0 precision fixes and the remaining handler-resolution and closure limits.


### Added

- `GB117` resolves a handler in a nested table path (`Module.Handlers.onHorn`,
  `localHandlers.Group.onHorn`).
- `GB118` follows a closure stored in a local (`local destroy = function() ... end;
  destroy()`) and a local function called later.
- Seven pinned negatives from the 46-project scan; the GB118 corpus is now 25 projects
  (1 positive, 18 negatives, 6 edges).
- The GB117 corpus grows to 15 projects (12 positives, 3 negatives), adding four newer
  A-Chassis forks and two older ones.

### Fixed

- A property write of a selected value no longer marks the container as client-selected:
  `part.CFrame = template.CFrame; part:Destroy()` is quiet. A wider scan of 46 public
  projects now reports no GB118 or GB117 findings.

## v2.1.0 - 2026-12-05

Plut 2.1 adds ownership provenance: values that belong to the requesting player, their
plot or their vehicle; ownership guards that only protect the branch they cover; helper
return values; and closures passed to `task.defer` and friends. `GB117` also gets a
pinned public corpus and a more precise action guard.

### Added

- `GB117` follows a handler stored in a table literal (`local Handlers = { onHorn =
  function ... }`) and one exported from a module (`return { onHorn = function ... }`),
  in addition to function declarations, assignments and aliases.
- `GB117` matches a plugin remote by the script's parent instance
  (`script.Parent.OnServerEvent`), so the A-Chassis `Scripts/Plugins/Tires/Server.luau`
  is the `Tires` remote even though the call does not name it.
- A pinned `GB117` corpus: A-Chassis and seven public forks. The official project and six
  forks produce two findings each; one fork produces one; a guarded `Mobile` handler is the
  negative row.
- `GB118` follows a helper's return value: `local item = getItem(id)` is reported when
  `getItem` returns a client-selected instance and the call carries a tainted argument.
- `GB118` analyzes a closure passed to `task.defer`, `task.spawn`, or `task.delay` with
  the captured taint, so a deferred `item:Destroy()` is reported.
- Ownership checks also recognize `x.OwnerUserId`, `x.OwnerId`, and
  `x:GetAttribute("OwnerUserId")` / `"OwnerId"` against `player.UserId`.

### Changed

- `GB117` only reads `OnServerEvent` connections, not every `.Connect`, and only analyzes
  server-context files in the project pass.
- `GB117` skips a handler that does not read the player or a client argument.
- `GB117` requires an ownership check before the first call or assignment that can act
  on the car; a check after the action no longer suppresses the finding.
- `GB117` is direction-aware for a simple ownership comparison: `~=` protects the code
  after a guard clause, `==` protects its then-branch, and a reversed check does not
  suppress the finding.
- The project pass walks calls nested in assignments and conditions, and `GB118` runs a
  two-pass return-summary analysis before the sink pass.
- Ownership is a must-fact across a control-flow join: a value self-owned on one branch
  and shared on another is no longer treated as the player's, so the shared branch can
  report.

### Fixed

- `GB118` checks ownership at the sink through a CFG fact: `x.Owner.Value == player`,
  `x.Owner.Value ~= player`, and `x:GetAttribute("Owner") == player.UserId` protect only
  the branch that reaches the sink. A check after the sink, or for another object, no
  longer suppresses the finding.
- `GB118` reports an inline unparent, `Items.itemsLUT[id].Parent = nil`, not only a bound
  local.
- `GB118` no longer treats a client index into the player's own backpack or character, or
  the player's own key into a server table (`playerCars[player.UserId]`), as a
  client-selected instance. The handler's player parameter now carries `SELF_OWNED`
  provenance, which survives lookups, indexing, field paths (`plot.Items`) and a helper
  called with the player (`Plots.get(player)`). A helper called with a client id stays
  selected.
- An index into a client-owned table (`clientTable[id]`) stays `GB111`, not `GB118`.

## v2.0.0 - 2026-12-04

Plut 2.0 is the first tagged release under the Plut name. The rule behavior and defaults
are unchanged; the command, configuration, cache and crate names moved. `plut-core`
continued publishing through the rename, so 2.0.0 is the first complete set of crates.

### Breaking

| 1.x | 2.0 |
| --- | --- |
| `guardblox` binary | `plut` |
| `guardblox.toml` | `plut.toml` |
| `GUARDBLOX_ALL_RULES` | `PLUT_ALL_RULES` |
| `.guardblox/` cache | `.plut/` |
| `guardblox-*` crates | `plut-*` crates |
| `XopoIII/GuardBlox` action | `XopoIII/Plut` action |

The migration is a rename only: findings, rule IDs, exit codes, config keys and report
schemas keep their meaning. `GB117` and `GB118` remain opt-in.

### Added

- All seven crates are published from the same tag: `plut-syntax`, `plut-core`,
  `plut-taint`, `plut-report`, `plut-rules`, `plut-metrics` and `plut-cli`.
- Every crate ships a `README.md`, so crates.io shows the description. The old
  `plut-core` 1.16.0 warning is historical and cannot be changed retroactively.
- `GB118` covers `WaitForChild`, `GetChildren`/`GetDescendants`, `Parent = nil`, helper
  modules, and a client-key index into a server table such as `Items.itemsLUT[uuid]`.
- The pinned GB118 public corpus with `BSheII/KatsCafe` as the first confirmed positive.

### Measurement

- GB118 public corpus: 18 projects, 1 positive with 2 findings, 11 negatives, 6 edges,
  0 mismatches.
- Vulnerable corpus: 9 of 9.
- Public corpus: GB118 has no findings on the 35 library-heavy projects.
- Place corpus: seven real place files, unchanged.
- Cross-module suite: 16 cases.

## v1.17.0 - 2026-12-04

### Added

- `GB118` covers `WaitForChild` in addition to `FindFirstChild*`.
- `GB118` covers `GetChildren()` and `GetDescendants()` indexed by a client key. The list
  carries `SERVER_CHILDREN`; an element indexed by a tainted value becomes
  `CLIENT_SELECTED`, a constant index stays a server-selected instance.
- `GB118` covers `item.Parent = nil` in addition to `Destroy`/`Remove`/`ClearAllChildren`.
- `GB118` treats a client-key index into a server table (`Items.itemsLUT[uuid]`) as a
  selected instance, which is the shape of the first confirmed public positive.
- `GB118` follows these forms into a helper module through `require`.
- Golden and precision fixtures for the new forms.
- `gb118-corpus.tsv`: a pinned public corpus with one confirmed positive project,
  negatives, and edge cases. `scripts/fetch-gb118.sh` downloads it;
  `scripts/gb118-report.sh` checks the expected GB118 count per project.

### Measurement

- GB118 public corpus: `BSheII/KatsCafe` produces 2 findings; 11 negative and 6 edge
  projects produce 0. `scripts/gb118-report.sh` passes every expected count.
- Vulnerable corpus: 9 of 9 expected findings still produced.
- Public corpus (35 projects, all rules): the new generic table index still has no
  findings there.
- Place corpus: seven real place files, same results as v1.16.0.
- Cross-module suite: 16 cases.

## v1.16.0 - 2026-12-04

### Added

- `GB118` follows the client-selected key into a required module. The project pass now
  carries an ownership-guard flag through `flow::run`; a guard in the caller or the callee
  suppresses the finding, and one unguarded caller keeps it.
- Cross-module `GB118` fixtures: sink in a module, caller guard, and two callers where one
  is unguarded.

### Changed

- `flow::run` takes an optional ownership-marker list and a sink that receives the guard
  flag. `GB110`, `GB111` and `GB114` pass `None` and ignore the flag, so their behavior is
  unchanged.
- `GB118`'s product path is the project pass. The per-file pass remains for the synthetic
  rule tests and the same-file shape.

### Measurement

- Vulnerable corpus: 9 of 9 expected findings still produced.
- Public corpus (35 projects, all rules): still quiet for the taint-era rules; `GB118`
  remains without findings and opt-in.
- Place corpus: seven real place files, same results as v1.15.0.
- Cross-module suite: 14 cases.

## v1.15.0 - 2026-12-04

### Added

- `GB118` (opt-in) `client-selected-instance-destroyed`: a client key selects a
  server-owned instance through `FindFirstChild*`, and the handler destroys it without an
  ownership check. This is the consumer for the new `CLIENT_SELECTED` provenance tag.
- The taint engine tags a lookup on a server-owned receiver with a client key as
  `CLIENT_SELECTED`. It is deliberately distinct from `CLIENT_OWNED`: `GB109` still treats
  the selected object's server-owned transform as server data, and `GB111` still reports
  genuinely client-owned instances.
- `GB117` reads `OnServerInvoke` assignments in addition to `Connect`.
- `GB117` finds functions assigned to a module field: `M.onHorn = function(...)` and
  `M.onHorn = localFunction`.
- Shared `has_ownership_check`: an ownership marker must appear in a condition or an
  `assert`, not in a log line. It is used by `GB117` and `GB118`.

### Changed

- `GB117`'s guard detection is AST-based instead of a body-wide substring search. A
  comment or a `print("owner", player)` no longer counts as an ownership check.

### Measurement

- Vulnerable corpus: 9 of 9 expected findings still produced.
- Public corpus (35 projects, all rules): still quiet for the taint-era rules; `GB118`
  produces zero findings, so it stays opt-in.
- Place corpus: seven real place files, same results as v1.14.0.

## v1.14.0 - 2026-12-04

### Added

- Inline `require` handler targets: `Connect(require(script.Handlers).onMoney)` and
  `OnServerInvoke = require(script.Handlers).onMoney` are resolved by the project pass.
  `GB110`, `GB111`, `GB113`, `GB114` and `GB117` follow them.
- `GB117` follows named handlers: `Connect(onHorn)` in the same file,
  `Connect(Handlers.onHorn)` through a local `require`, and the inline form above.
- `[rule.GB117]` options: `remotes` and `sanitizers` replace the fixed A-Chassis names.
  An empty `remotes` list turns the name check off.

### Changed

- `GB117` moved its product path to a project pass so it can use the configured lists and
  resolve named handlers. The per-file pass remains for the built-in defaults.
- The configuration guide now states that `sourcemap.json` maps names and `className` onto
  paths but does not carry script properties, so `RunContext` comes from the service and
  filename suffix for a filesystem scan. Studio and place files read the live or serialized
  property instead.

### Measurement

- Vulnerable corpus: 9 of 9 expected findings still produced.
- Public corpus (35 projects, all rules): still quiet for the taint-era rules.
- Place corpus: seven real place files, same results as v1.13.0.

## v1.13.0 - 2026-12-04

### Added

- Cross-module named handlers: `Connect(Handlers.onMoney)` and
  `OnServerInvoke = Handlers.onMoney` are resolved through a local `require`, so `GB110`,
  `GB111`, `GB113` and `GB114` follow a handler defined in another module. The target must
  be a dotted name whose first segment is a local `require`; an inline
  `require(...).onMoney` is not followed.
- `plut place` reads the serialized `RunContext` enum on a `Script`: `Server` and
  `Client` are honored, `Plugin` is treated as unknown, and `Legacy` or a missing property
  falls back to the container. A legacy `Script` in `ReplicatedStorage` is now shared
  instead of being labelled server.

### Changed

- The documented limits for `GB109`, `GB110` and `GB117` now match the code: the
  key/value lookup distinction, the exact handler-target shapes that are followed, and
  the fixed A-Chassis remote list with no named-handler follow.

### Measurement

- Vulnerable corpus: 9 of 9 expected findings still produced.
- Place corpus: seven real place files still read; the 2022 combat place keeps its
  `GB401` findings.
- New tests: a `RunContext` fixture, two dotted-handler fixtures, and a cross-module
  `GB113` handler fixture.

## v1.12.0 - 2026-12-04

### Added

- `GB117` `vehicle-remote-without-ownership` (opt-in): an A-Chassis remote such as
  `SmeersLightsHandler`, `Horn` or `Smoke_FE` runs without an owner check or a session
  token. This is the disclosure pattern from `SmeersLightsHandler-REV`.
- `plut place`: read `.rbxl`, `.rbxlx`, `.rbxm` and `.rbxmx` with `rbx-dom`, extract
  every script with a `Source` property, and analyze it with instance paths. Real places
  from `dwmk/RobloxGames` are readable; scripts without source or disabled are counted,
  not hidden.
- Named handlers in the taint engine: `GB110`, `GB111`, `GB112`, `GB113`, `GB114` and
  `plut trace` resolve `OnServerEvent:Connect(onMoney)`, `OnServerInvoke = onMoney`
  and `local onMoney = function(...)` in the same file.
- `GB110` has a rule-level named-handler fixture.

### Fixed

- `GB109` treated a client key that selects a server object as a client-chosen
  `CFrame`. `checkpoints:FindFirstChild(area)` now returns server data on a server-owned
  receiver, while a lookup on a client instance still keeps the client's identity.
- `GB111` keeps the child of a client-owned instance client-owned, so the server-lookup
  fix does not silence a real target-spoofing finding.
- `GB112` recognises a cooldown assigned to a boolean and used as `if passedCooldown then
  ... end` around the call, not only a guard clause. A real 2022 place (`trenches-at-home`)
  produced six false positives before this fix; the cooldown was already there.
- `GB110` recognises a two-sided numeric guard (`x < 0 or x > 100`) as a finiteness
  proof on the fallthrough path. A one-sided bound is deliberately not enough, because it
  still admits one infinity.
- Golden pairs from the public Luau security checklist (`dig1t/skills`): client damage,
  inline numeric bounds, a named rate limiter and a length guard are checked as BAD/GOOD
  pairs in `tests/golden.rs`.

### Measurement

- Vulnerable corpus: 9 of 9 expected findings still produced.
- Public corpus (35 projects, all rules): the six taint-era rules remain quiet.
- Real place files: `Photon_2.rbxl` and `BanglaBattlegrounds_20240706_01.rbxl` from
  `dwmk/RobloxGames` are read and analyzed (10 and 24 scripts).
- Golden set: 4 BAD/GOOD pairs from the public checklist pass.
- Place corpus: seven files from `KH0DIN/Biggest_Uncopylocked_Roblox_Games_Library`
  (2006-2026) are read by `plut place`; six are quiet, and the 2022 combat place has
  three `GB401` findings after the `GB112` false positives were fixed.
- The workspace suite includes `GB117`, `place`, named taint handlers and the GB109
  regression.

## v1.11.0 - 2026-12-04

### Added

- `plut trace`: print the handlers, client-controlled parameters, calls and
  sanitizers the taint engine sees. This is the "why is this quiet?" tool.
- Named remote handlers: `OnServerEvent:Connect(onMoney)`, `OnServerInvoke = onMoney`,
  `local onMoney = function(...)` and table methods are followed by `GB101`/`GB103`.
- `local RS = game:GetService("ReplicatedStorage")` then `require(RS.util)` now resolves
  to the module, so a client value is followed through the common service-alias shape.
- Run context is inferred from path components when there is no sourcemap:
  `ServerScriptService`, `src/server`, `ServerScript`, `src/client`, `src/shared`.
- A vulnerable corpus (`vulnerable.tsv`, `scripts/fetch-vulnerable.sh`,
  `scripts/vulnerable-report.sh`): 9 of 9 expected findings on pinned public projects.
- A mutation suite and cross-module project fixtures.

### Fixed

- `GB101` treated any condition that named a client value as a check. `if coins.Value >=
  price then coins.Value -= price end` is business logic, not a validation, and now
  reports. Type, nil, length and literal-bound checks still silence the rule.
- `GB111` treated a server-created instance as client-owned after a client value was
  written into one of its properties. Parent taint no longer carries `INSTANCE` or
  `CLIENT_OWNED`, and a `:Clone()` result is a server-created instance.
- `GB113`'s reachable-file fallback analysed every function in a required file and could
  report a lifecycle callback such as `PlayerAdded` as a race. The named call graph and
  the field map cover the shapes the fallback was added for; the fallback is removed.
- `GB109` is known to report a client-chosen checkpoint as a client-chosen `CFrame`; the
  vulnerable corpus records it as a false positive rather than hiding it.

### Measurement

- Public corpus (35 projects, all rules): the six taint-era rules are still quiet.
- Vulnerable corpus (9 expected findings, all rules): 9/9 produced.
- The full workspace test suite includes named-handler, guard, cross-module, mutation and
  vulnerable-shape cases.

## v1.10.0 - 2026-12-04

### Added

- `GB112` `missing-server-rate-limit` (opt-in): a remote handler reaches a DataStore,
  MemoryStore, MessagingService, TeleportService, HttpService or `InvokeClient` call with
  no cooldown guard before it.
- Cross-module sinks for `GB110`, `GB111` and `GB114`: the rules follow a tainted handler
  argument into local functions and required modules, map the argument onto the callee
  parameter, and report the sink at the module that contains it. A sanitizer applied in
  the caller is copied to the parameter.
- `--fix` refuses to write a file whose content changed since the analysis. The finding
  carries a stable FNV-1a source hash and the file is skipped with a message.
- The LSP runs the project analysis on `initialize` and on save, so sourcemap and
  cross-module findings appear as diagnostics next to the file-level ones.
- `plut studio --filter <GLOB>` scans a subset of a place by instance path.
- JSON output from `plut studio` carries a `studio` object with the instance, mode,
  datamodel and read counts.
- Play mode merges the `Server` and `Client` datamodels, so client-only scripts are not
  missing from a live scan.
- A mutation suite removes the guard from a guarded shape and asserts that the rule fires,
  covering `GB110`-`GB115`.

### Changed

- `GB110`, `GB111` and `GB114` are project-level rules as well as handler rules; the
  handler body is still checked by the per-file pass.
- The six taint-era rules remain opt-in. The 35-project corpus and the live place still
  produce no findings from them; the mutation and precision suites are the evidence that
  the guards are what silence them.

## v1.9.0 - 2026-12-04

### Added

- `plut studio`: analyze the scripts in an open Roblox Studio place through Studio's
  built-in MCP server. No plugin and no local HTTP bridge; the command reads the place,
  maps instance paths, skips generated files and runs the normal analyzer.
- Taint engine: a hand-rolled worklist over a three-value lattice, with tags, sanitizers,
  branch facts, a per-function CFG, handler discovery and project-level call following.
- Six opt-in rules built on the engine: `GB110` (untrusted number reaches persistent
  state), `GB111` (instance spoofing), `GB113` (yield before state commit), `GB114`
  (unvalidated UTF-8 and table bombs), `GB115` (client-owned character property) and
  `GB116` (unbounded Blink IDL field).
- `GB113` follows a handler into local functions, required modules, injected dependency
  fields, lock wrappers and `pcall` callbacks, and recognises a session recheck after a
  yield.
- Structured remediation: every new rule carries `exploit` and `remediation`, printed by
  the human output and carried by JSON, SARIF `properties` and MCP.
- `--fix`: dry-run by default, with `Safe`, `Migration` and `ReviewRequired` levels,
  overlap and UTF-8 checks, and a reparse before writing.
- `plut lsp`: a stdio Language Server that publishes file-level diagnostics for the
  open document.
- `--format markdown` for pull requests and step summaries, and `--format badge` for a
  static SVG shield.
- GitHub Action `summary` input appends the Markdown table to the step summary.
- Agent templates: `templates/CLAUDE.md` and `templates/.cursorrules`.
- The precision corpus now covers 36 recent projects and the report names the rules that
  fired.

### Changed

- `GB113` became a project-level rule as well as a handler rule; a race inside a required
  module is reported at the module that contains it.
- `GB116` supersedes `GB902` at the same span when both are enabled.
- The LSP is file-level only; project rules that need a sourcemap stay on the command line.
- New rules remain opt-in until the corpus shows the patterns and the false-positive rate
  is measured.

## v1.8.1 - 2026-12-04

- Refresh the GitHub Action listing: update the README, description and tags so the action is discoverable by "luau".
- Add repository topics for the action.

## v1.8.0 - 2026-12-04

### Added

- Custom rules in Luau. A project can keep `*.luau` files in `.plut/rules/`; each
  returns a rule table and runs through LuneBlox with the normal scan. Findings use the
  same human, JSON, SARIF and baseline paths as the built-in catalog, and `[rules]` can
  switch a custom ID off. See the custom-rules guide.
- `[custom]` configuration: `dir`, `runtime` and `timeout`.
- `luneblox` is part of `rokit.toml`, so the runtime the rules need comes with the toolchain.

## v1.7.0 - 2026-12-04

### Added

- `GB503` now reports `DescendantAdded` or `ChildAdded` counting in a client file that also
  calls `Kick`, the same fragile-detection class as the `Stats` count and log probe. It
  remains opt-in.

## v1.6.0 - 2026-12-04

### Fixed

- A table field written from a client value now taints the table for the rest of the same
  handler. `state.pending[player] = amount` followed by a read of
  `state.pending[player]` is no longer a silent round trip. This is name-based and closes
  the same-handler server-table hop; a value stored in one function or module and read in
  another is still outside the engine.

## v1.5.0 - 2026-12-04

### Fixed

- A sanitizer shadow inside an `if`, a loop or a local function no longer clears the outer
  tainted value for the rest of the handler. A top-level `math.clamp` or named validator
  still bounds the whole body. This is a recall fix shared by `GB101`, `GB103`, `GB105`,
  `GB109`, `GB902` and `GB905`.

## v1.4.0 - 2026-12-04

### Added

- `GB906` `client-value-written-to-saved-profile` (opt-in): a client value written into a
  ProfileStore/ProfileService `profile.Data`, a Lapis `document:write`, or a DataStore2
  `store:Set`. The rule is gated on the framework dependency and covers the same write
  through a required module.

## v1.3.0 - 2026-12-03

### Added

- `GB902` now follows a schema field through a required module as well as through a local
  function. A module-hop finding names the event and the route (`Wallet.add -> ...`); direct
  and local findings still name the field. `GB905` keeps the profile sink.

## v1.2.0 - 2026-12-03

### Added

- `plut metrics --hotspots` ranks files by the security findings attached to them and
  their maximum cyclomatic complexity. The score is
  `errors * 20 + warnings * 5 + info + max_complexity`; it is a review order, not a defect
  count. The list is included in the JSON report and limited by `--hotspot-limit`.

## v1.1.0 - 2026-12-03

### Added

- `GB105` now owns `Humanoid.Jump` and `Humanoid:ChangeState(...)`, in addition to the
  Humanoid properties it already covered. A client value that sets either one is the same
  movement authority as `WalkSpeed` or `Health`.
- `GB905` now catches `table.insert(profile.Data, value)` and a call that passes
  `profile.Data` with a client value to a named writer (`insert`, `write`, `save`, `set`,
  `update`, `edit`, `trade`, `tx`). A reader such as `Save.read(profile.Data, value)` stays
  quiet.

### Changed

- The full corpus and the two private games were re-run with the wider `GB105` and `GB905`
  coverage. No new findings appeared; the opt-in/default decisions are unchanged.

## v1.0.0 - 2026-12-03

### Added

- `GB108` `instance-new-computed-class` (opt-in): `Instance.new(expr)` with a class chosen at
  runtime, in server or client code. The rule is measured on the full corpus and stays opt-in
  because generic factories use it legitimately.
- A stability and versioning page: rule IDs, config, JSON, SARIF, baseline, exit codes and MCP
  tool names are frozen for 1.x.

### Fixed

- BlinkBlox listener detection no longer depends on the generated module being called `Net`.
  `GB902` and `GB921` now understand `Wire`, `Server`, `Network` and wrapped listeners such as
  `Profile.wrap("net.Intent", function(player, intent) ... end)`.
- A hand-written file that mentions a generated file in prose is no longer skipped as
  generated. Only the generator's own strong markers (`@generated`, `autogenerated`,
  `do not edit`, `not meant to be edited`, `machine generated`) skip a file.

### Changed

- The full 26-project corpus was run with `PLUT_ALL_RULES=1`: 1 449 files, 3 default
  findings, 501 all-rules findings. Every opt-in rule stays opt-in. `cn` and `fish` are used
  as private precision projects.
- Reserved IDs `GB305` and `GB405` are formally dropped. `GB305` overlaps `GB304` without a
  precise sink; `GB405` is a style and migration issue, not a security rule.

## v0.3.0 - 2026-12-03

### Added

- `GB902` `blinkblox-client-field-becomes-authoritative` (opt-in): a field from a
  `From: Client` event in a `.blink` schema reaches `.Value`, a privileged call, Humanoid
  state, a transform or a saved `KeepBlox` profile. The rule names the schema field and the
  event, and replaces the generic `GB101`, `GB103`, `GB105`, `GB109` or `GB905` finding at the
  same span.

### Changed

- The `.blink` reader now understands named structs, inline structs, type packs, scopes and
  events declared inside a scope, in addition to the original option and event fields. It
  still ignores imports, generic merges and client `function` declarations.

## v0.2.1 - 2026-12-03

### Changed

- Renamed the composite GitHub Action to "Plut Luau Security Scanner" so it can be
  published to the GitHub Marketplace.
- Improved README and documentation landing page for SEO and generative-engine
  optimization: clearer definitions, FAQ blocks, metadata and structured data.

## v0.2.0 - 2026-12-03

### Added

- `GB109` `client-value-sets-transform`: a remote value written to `CFrame`, `Position`,
  `Velocity`, an assembly velocity, or passed to `PivotTo`/`MoveTo`. The movement half of
  the trust boundary, split out of `GB101` the way `GB105` split Humanoid state.
- `GB501` `client-script-kicks-player`: a `Kick` in client code, which an exploiter can
  delete and which can kick an honest player when it false-positives.
- `GB502` `executor-api-in-game-code`: `getgc`, `hookfunction`, `setreadonly`,
  `getrawmetatable`, `getgenv`, `getcustomasset`, `getnamecallmethod` or `__namecall` in
  game code.
- `GB503` `fragile-client-detection` (opt-in): `Stats` counts or log probes with a kick, a
  `FindService` on an executor-only service, or an exploit asset's fetch status.
- `GB504` `client-script-hiding` (opt-in): `script.Parent = nil` and
  `getfenv().script = nil`.
- `GB905` `client-value-written-to-keepblox-profile` (opt-in): a remote value written below
  `profile.Data`, locally and across a `require`.
- `GB103`'s module walk is shared with `GB905`; the project-level pass and the file-level
  rule each own their spans.

### Changed

- `GB101` keeps `.Value` and the privileged calls; `GB109` owns transforms and velocities,
  so one exploit still produces one finding with the specific message.

## v0.1.1 - 2026-12-03

### Added

- `plut_metrics` MCP tool: an agent can ask for the maintainability report through the
  same stdio server as `plut_scan`.
- A composite GitHub Action at the repository root. It downloads the release binary for the
  runner, scans the path and fails the step on findings.
- `x86_64-apple-darwin` release archive, so Intel Macs use the same prebuilt path.

## v0.1.0 - 2026-12-03

### Added

- Project model from a Rojo sourcemap, with `default.project.json` and filename
  suffix fallbacks.
- Run-context resolution for server, client, shared and unknown files.
- Human, JSON and SARIF output, plus `--write-baseline` / `--baseline`.
- Security rules: `GB101`, `GB102`, `GB103`, `GB104`, `GB105`, `GB201`, `GB202`,
  `GB301`, `GB302`, `GB304`, `GB307`, `GB901`, `GB903`, `GB910`, `GB911`, `GB921`.
- Opt-in rules: `GB106`, `GB107`, `GB203`, `GB204`, `GB303`, `GB306`, `GB308`,
  `GB309`, `GB401`-`GB404`, `GB904`.
- `GB103` follows a client value across `require` boundaries, with `.luaurc` aliases.
- `plut metrics`: raw lines, cyclomatic complexity, maintainability index and
  Halstead volume. `--max-cc` and `--min-mi` are opt-in gates.
- `plut mcp`: a Model Context Protocol server with `plut_scan`.
- A page per rule under `docs/rules`, each with its false-positive boundary.

### Fixed

- Luau if-expressions no longer count as statement blocks, so handlers and module
  exports that contain one are read to the real end.
- Guard clauses are shared by `GB101` and `GB103`, and a guarded call is not followed
  into a local function.
- `math.clamp` and named validators stop taint on the bound value.

### Security

- The precision corpus is pinned by commit and stays out of the repository.
