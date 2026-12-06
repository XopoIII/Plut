#!/bin/sh
# Compare full_moon's accept/reject decision with the official Luau parser on the
# fetched corpora. A file the official parser accepts and full_moon rejects is a silent
# false negative; the gate fails on it. The reverse is reported but does not fail.
#
# The corpus is public and pinned; this gate is a scheduled job, never a user-machine
# cost. Run scripts/fetch-corpus.sh and the other fetchers first.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

files="$work/files"
: > "$files"

for dir in tests/corpus tests/gb117 tests/gb118 tests/vulnerable tests/samples; do
    [ -d "$dir" ] || continue
    find "$dir" \
        \( -path 'tests/gb118/candidates' -prune \) -o \
        \( -type d \( \
            -name node_modules -o \
            -name Packages -o \
            -name roblox_packages -o \
            -name roblox_server_packages -o \
            -name vendor -o \
            -name tests -o \
            -name spec -o \
            -name specs -o \
            -name benchmarks -o \
            -name examples \
        \) -prune \) -o \
        \( -type f \( -name '*.lua' -o -name '*.luau' \) ! -name '*.d.luau' -print \) >> "$files"
done

if [ ! -s "$files" ]; then
    echo "parse-parity: no corpus files; run the fetch scripts first" >&2
    exit 2
fi

echo "parse-parity: $(wc -l < "$files" | tr -d ' ') files"

# full_moon side: one process, one line per rejected file.
cargo run --quiet --locked --manifest-path "$root/Cargo.toml" \
    -p plut-syntax --example parse_probe < "$files" > "$work/fullmoon"

# Official side: batches, then keep only the SyntaxError lines. Type and lint
# diagnostics are irrelevant here. `luau-lsp` writes diagnostics to stderr.
luau="${LUAU_LSP:-luau-lsp}"
: > "$work/official"
tr '\n' '\0' < "$files" \
    | xargs -0 -n 200 "$luau" analyze --platform=standard 2>&1 1>/dev/null \
    | sed -n -E 's/\([0-9]+,[0-9]+\): SyntaxError:.*$//p' \
    >> "$work/official" || true

sort -u "$work/fullmoon" > "$work/fullmoon.sorted"
sort -u "$work/official" > "$work/official.sorted"

fullmoon_rejects=$(wc -l < "$work/fullmoon.sorted" | tr -d ' ')
official_rejects=$(wc -l < "$work/official.sorted" | tr -d ' ')
echo "parse-parity: full_moon rejects $fullmoon_rejects, official rejects $official_rejects"

# Dangerous direction: official accepts, full_moon rejects.
comm -23 "$work/fullmoon.sorted" "$work/official.sorted" > "$work/missed"
# Informational: full_moon accepts, official rejects.
comm -13 "$work/fullmoon.sorted" "$work/official.sorted" > "$work/extra"

if [ -s "$work/missed" ]; then
    echo "parse-parity: official parser accepts, full_moon rejects:" >&2
    cat "$work/missed" >&2
    exit 1
fi

if [ -s "$work/extra" ]; then
    echo "parse-parity: note: full_moon accepts, official parser rejects:" >&2
    head -20 "$work/extra" >&2
fi

echo "parse-parity: ok"
