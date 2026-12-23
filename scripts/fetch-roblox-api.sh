#!/bin/sh
# Download the pinned Roblox API dump used to generate crates/plut-rules/data/roblox-api.tsv.
#
# Usage: fetch-roblox-api.sh [OUTPUT]
# Default output: tests/roblox-api/API-Dump.json (gitignored).
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
out="${1:-$root/tests/roblox-api/API-Dump.json}"
commit=b044d34a6e6a5e39fc524ae7ced86f0786fc6311
url="https://raw.githubusercontent.com/MaximumADHD/Roblox-Client-Tracker/$commit/API-Dump.json"
expected=a54aff836124321fd6d4d5d8083a2113848e66b15c678eca0b0aa7a0a8b121b3

mkdir -p "$(dirname "$out")"
tmp="$out.tmp"
curl -fsSL --retry 3 --max-time 300 "$url" -o "$tmp"
actual=$(shasum -a 256 "$tmp" | awk '{print $1}')
if [ "$actual" != "$expected" ]; then
    rm -f "$tmp"
    echo "fetch-roblox-api: checksum mismatch: got $actual, expected $expected" >&2
    exit 1
fi
mv "$tmp" "$out"
echo "roblox-api: $out"
