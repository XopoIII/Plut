# Contributing

Plut is small enough that the process is one paragraph.

## Hooks

Run this once per clone:

```sh
lefthook install
```

The pre-commit hook runs the same static checks as CI: fmt, clippy, the 500-line
limit, English-only, cargo-deny and cargo-machete. The pre-push hook runs the tests
and the doc tests. A red hook is a red CI, found before the push.

## Before a pull request

```sh
cargo fmt --all
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo nextest run --workspace --all-features
cargo deny check
```

All four must be clean. The tree is at zero warnings and stays there.

## Deeper checks

The two expensive checks run on demand, not on every pull request:

```sh
cargo install cargo-fuzz
cargo fuzz run parse            # the parser must not panic on arbitrary input

cargo install cargo-mutants
cargo mutants -p plut-taint     # a surviving mutant is a missing test
```

Property tests live in `crates/plut-core/tests/properties.rs` and run with the normal suite.

## Sign-off

Every commit carries a Developer Certificate of Origin sign-off. There is no CLA.

```sh
git commit -s -m "rule(GB201): report a computed loadstring string"
```

The sign-off certifies that you wrote the change or have the right to submit it under the
project license (MIT OR Apache-2.0), per <https://developercertificate.org/>.

## Rules

A new rule is not a patch to a big file; it is a module with fixtures.

- `crates/plut-rules/src/<rule id>.rs` - the check, under 200 lines.
- `tests/fixtures/<rule id>/positive/` - at least three files that must fire.
- `tests/fixtures/<rule id>/negative/` - at least three that must not, including the
  trickiest case you found while writing it.
- An `insta` snapshot of the rendered finding.
- A doc page under `docs/`, written from the rule metadata, with the false-positive
  boundary stated explicitly.

A rule that cannot hold 100% precision on real code is narrowed or removed. Removing a rule
is a success of the process, not a failure.

## Language

Everything in the repository is English. `scripts/check-english.sh` rejects anything else.

## Roblox API table

`crates/plut-rules/data/roblox-api.tsv` is generated from the pinned Roblox API dump:

```sh
sh scripts/fetch-roblox-api.sh
python3 scripts/generate-roblox-api.py
```

Update the commit and checksum in both scripts when refreshing the dump. The generator is
deterministic; commit only the generated TSV, never the 8 MB dump.
