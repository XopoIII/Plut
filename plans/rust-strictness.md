# Rust strictness plan

Status: research verified on 2026-12-07 against the installed toolchain and the
official documentation. All stages are applied.

Toolchain used for verification:

- Rust 1.100.0 (2026-11)
- Clippy 0.1.100
- cargo-deny 0.20.2
- rustfmt 1.11.0

The rules in `AGENTS.md` still win over this document: the tree stays at zero
warnings, Rust files stay under 500 lines, and everything in the repository is
written in English.

## 1. Verified facts

### 1.1 Lints and manifests

| Claim | Verified reality |
| --- | --- |
| `[lints]` in `Cargo.toml` and `#[expect]` instead of `#[allow]` | Correct. `#[expect]` is stable since Rust 1.81 and `clippy::allow_attributes` enforces it. |
| `too_many_lines_in_file` and `too-many-lines-in-file-threshold` | Do not exist in Clippy 0.1.100. They are only a proposal (rust-clippy issue 16674, pull request 16675). The 500-line limit stays in `scripts/check-file-size.sh`. |
| `too-large-for-stack = 8192`, "default 16384" | Wrong. The default is 200 and the key affects `boxed_local` and `useless_vec`, not stack frames. Stack frames use `stack-size-threshold` (default 512000); arrays use `array-size-threshold` (default 16384). |
| `trivial-copy-size-limit`, "default 128" | Wrong. The default is `target_pointer_width` (8 on x86_64). |
| `rust-version = "1.85"` | That is the minimum for edition 2024. This workspace is on 1.100, the current stable, and `AGENTS.md` requires the current stable minor. Do not downgrade. |
| `unsafe_code = "forbid"` plus `undocumented_unsafe_blocks = "deny"` | Contradictory: the second lint is dead when unsafe is forbidden. This repository has no unsafe code, so forbid is free here. |
| `unused_crate_dependencies` | Known false positives in workspaces (dev-dependencies, feature-gated code). `cargo machete` is the better tool. |
| `print_stdout` and `print_stderr` denied workspace-wide | The CLI prints reports by design (41 `println!` and 31 `eprintln!` in production code). Scope this to the CLI crate or leave it allowed. |
| `panic`, `unwrap_used`, `expect_used` denied immediately | 668 warnings under the proposed set, 165 of them in tests. Requires test scoping and staging. |
| `use_small_heuristics = "Max"` | Valid, but it reflows the whole tree and is a style choice, not strictness. Most other rustfmt options in the proposal are already defaults. `style_edition` is the modern key. |
| `cargo machete` in CI | The tool is not installed locally. `taiki-e/install-action` supports `cargo-machete`. |

### 1.2 cargo-deny 0.20.2

| Claim | Verified reality |
| --- | --- |
| `[advisories] version = 2`, `[licenses] version = 2` | Not documented fields in 0.20.2. The config parser accepts them silently, but they mean nothing. |
| `yanked = "deny"` | Real field of `advisories::Config`. |
| `db-path = "~/.cargo/advisory-db"` | Real field, but the default is `$CARGO_HOME/advisory-dbs` (plural). Do not override it without a reason. |
| `allow-registry = ["https://github.com"]` | Wrong. This is a registry index URL filter. The value would make every crates.io dependency an unknown registry. The default already allows the crates.io index. |

### 1.3 Complexity

| Claim | Verified reality |
| --- | --- |
| `cognitive_complexity` is in `nursery` | Wrong: it is in `restriction` and is allow-by-default. It must be enabled explicitly. Measured in this repository with threshold 15: 1 hit (19/15). |
| `excessive_nesting` must be added | It is in `complexity`, already covered by `all = deny`. The default threshold is 0, which effectively disables it. Measured here: threshold 4 gives 99 hits, threshold 5 gives 8. |
| `type_complexity` must be added | Already in `all`. Default threshold 250. Measured here at 150: 6 hits. |
| `struct_excessive_bools`, `fn_params_excessive_bools` | Both are `pedantic` and already enabled. At `max = 3`: 1 struct hit (currently explicitly allowed) and 0 function hits. |
| `max-struct-bools = 3`, `max-fn-params-bools = 3` | Correct, these are the defaults. |
| Cyclomatic complexity | There is no cyclomatic complexity lint in Clippy 0.1.100. |
| `mete` | Exists on crates.io, but at 0.1.2 it is too young to gate CI on. `rust-code-analysis` and `debtmap` are more mature. |
| "Classes" | Rust has no classes. It has structs, enums and impl blocks, and Clippy cannot measure the size of an impl as a whole. |

## 2. Current state

- `cargo fmt --check` passes.
- `cargo clippy --workspace --all-targets --all-features -- -D warnings` passes.
- Edition 2024 with `resolver = "2"`; edition 2024 implies resolver 3.
- No `clippy.toml` and no `rustfmt.toml`.
- 8 `#[allow]` attributes, no unsafe code, no `HashMap` (only `BTreeMap`), no doctests.
- `.github/workflows/rust.yml` duplicates `ci.yaml` without clippy or cargo-deny.

## 3. Plan

### Stage 0: configuration hygiene

1. `Cargo.toml`: `resolver = "2"` to `"3"`.
2. Delete `.github/workflows/rust.yml`.
3. Add `rustfmt.toml` with stable options only:

   ```toml
   edition = "2024"
   style_edition = "2024"
   max_width = 100
   newline_style = "Unix"
   ```

4. Add `clippy.toml` with the settings that do not introduce warnings yet, plus
   the policy settings:

   ```toml
   cognitive-complexity-threshold = 15
   excessive-nesting-threshold = 0
   type-complexity-threshold = 250
   too-many-arguments-threshold = 7

   allow-unwrap-in-tests = true
   allow-expect-in-tests = true
   allow-panic-in-tests = true
   allow-indexing-slicing-in-tests = true

   disallowed-methods = [
     { path = "std::env::set_var", reason = "Unsafe in a multi-threaded process since Rust 2024" },
     { path = "std::env::remove_var", reason = "Unsafe in a multi-threaded process since Rust 2024" },
   ]
   disallowed-types = [
     { path = "std::collections::HashMap", reason = "Use BTreeMap for deterministic output, or an explicit hasher" },
   ]
   ```

   `msrv` is omitted: Clippy reads `rust-version` from `Cargo.toml`.

5. `deny.toml`: add `yanked = "deny"` to `[advisories]`. Do not add
   `version = 2`, `db-path` or a custom `allow-registry`.
6. Add `cargo machete` and `cargo test --doc` to CI and the hooks
   (`nextest` does not run doctests).

Acceptance: all gates still pass with zero warnings.

Applied on 2026-12-07:

- `resolver = "3"`; stale `rust.yml` removed; `rustfmt.toml` and `clippy.toml` added.
- `yanked = "deny"` in `deny.toml`; `serde_json` updated to 1.0.157 for RUSTSEC-2026-0649.
- `cargo machete` and `cargo test --doc` wired into CI, hooks and `AGENTS.md`.
- The three `HashMap` sites in `plut-core`, `plut-rules` and `plut-cli` became
  `BTreeMap`; all maps are lookup-only, and the full suite passes.
- The nesting and type-complexity thresholds stay at their defaults until
  stage 1 fixes the 9 hits they produce at 5 and 150.

### Stage 1: cheap strictness

`[workspace.lints.rust]`:

```toml
unsafe_code = "forbid"
trivial_casts = "warn"
trivial_numeric_casts = "warn"
unused_qualifications = "warn"
```

`[workspace.lints.clippy]` additions:

```toml
allow_attributes = "warn"
allow_attributes_without_reason = "warn"
cognitive_complexity = "warn"
dbg_macro = "deny"
todo = "deny"
unimplemented = "deny"
unreachable = "deny"
float_cmp = "deny"
lossy_float_literal = "warn"
str_to_string = "warn"
clone_on_ref_ptr = "warn"
get_unwrap = "deny"
```

Then:

- Replace the 8 `#[allow]` attributes with `#[expect(..., reason = "...")]`, or
  split the functions that need them.
- Remove the `struct_excessive_bools` allowance and fix the single struct.
- Fix the 8 blocks nested deeper than 5, the complex types (6 at threshold 150),
  and the single function with cognitive complexity 19.
- Lower `excessive-nesting-threshold` to 5 and `type-complexity-threshold` to
  150 once those hits are fixed.

Applied on 2026-12-07:

- The rust and clippy lints above are in `[workspace.lints]`; there is not a
  single `#[allow]` left in `crates/`.
- `run_pass` in `plut-rules` was split into `flow/work.rs` (queue loop, call
  seeding, closure enqueueing, summary collection). `luau` in `plut-cli` takes a
  `LuauInput`, and `plut studio` and `run` were split into named phases.
  `script/flow.rs` was split into `flow.rs` and `taint.rs` to stay under 500 lines.
- The `Cli` flags were grouped into `FixArgs` and `OutputArgs`, so the struct no
  longer trips `struct_excessive_bools`.
- Complex types got names (`Seen`, `FunctionHead`, `ShapeAndFields`,
  `EditsByPath`, `Sources`, `RootReport`, `Baselined`, `ReadScripts`).
- Thresholds are now 5 for nesting and 150 for type complexity; the tree is at
  zero warnings, and all 684 tests pass.

### Stage 2: restriction lints for production code only

Enable `unwrap_used`, `expect_used`, `panic` and `panic_in_result_fn` with the
test allowances above. `indexing_slicing` is evaluated separately (see below).

Measured production hits: about 166 `expect`, about 123 indexing operations and
2 `panic`. Work crate by crate (`plut-syntax`, `plut-core`, `plut-taint`,
`plut-rules`, then the rest): replace with `?`, `match`, `get`, or `let-else`,
and use `#[expect(..., reason = "...")]` only where the invariant is real.

Applied on 2026-12-07:

- `unwrap_used`, `expect_used`, `panic` and `panic_in_result_fn` are enabled.
  `clippy.toml` allows them in tests, so the gate covers production code only.
- Every crate passes. The remaining hits were in test code, or in integration
  test fixtures, which carry a scoped
  `#![expect(clippy::expect_used, reason = "test fixtures fail loudly")]`.
- `indexing_slicing` is **not** enabled. After the local fixes (syntax line
  index, buffer slice, context counts, SARIF map), about 58 sites remain, all
  structural invariants: `NodeId` into a `Vec`, token offsets into a lexed file,
  `call.target` into a function table. Rewriting them with `.get()` would
  replace a panic on a real bug with a silent default. The local fixes are kept.

### Stage 3: optional

- `missing_docs`, `missing_debug_implementations`, `unreachable_pub`: a separate
  public-API documentation effort.
- `large_stack_frames` and `large_stack_arrays` with deliberate
  `stack-size-threshold` and `array-size-threshold`.
- Do not enable `nursery` as a group: it is unstable and this project tracks
  stable. Cherry-pick individual lints instead.
- External metrics (`rust-code-analysis`, `debtmap`) as a report, not as a gate.

Applied on 2026-12-07:

- `unreachable_pub`: 59 unreachable `pub` items became `pub(crate)`.
- `missing_debug_implementations`: every flagged type derives `Debug` (46).
- `missing_docs`: enabled; all 231 public items (modules, structs, fields,
  variants, constants and methods) are documented. `plut-rules/src/lib.rs`
  reached the 500-line cap, so `ContextMask` moved to `context.rs`.
- `large_stack_frames` is enabled on its own, not through `nursery`; it has no
  hits at the default threshold. `large_stack_arrays` already comes from
  `pedantic`.
- The built-in `plut metrics` command already reports cyclomatic and cognitive
  complexity, Halstead numbers and the maintainability index. External
  analyzers stay optional: `mete` is 0.1.x, and a new dependency is a decision.

## 4. Do not do

- `too_many_lines_in_file` or its threshold.
- `version = 2` in `deny.toml`, or `allow-registry = ["https://github.com"]`.
- `unsafe_code = "forbid"` together with `undocumented_unsafe_blocks`.
- Workspace-wide `print_stdout` or `print_stderr` denial.
- `panic`, `unwrap_used` or `expect_used` without test scoping.
- `nursery = "warn"` with `-D warnings` on stable.
