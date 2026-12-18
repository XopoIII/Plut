#!/bin/sh
# Run the capability benchmark and print its per-construct score.
#
# Every construct has paired positive and negative cases. A "known" case is one
# the engine should decide but does not yet: it is printed and does not fail the
# run, so the score moves when the fix lands.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

cargo test -p plut-rules --test capability --all-features -- --nocapture
