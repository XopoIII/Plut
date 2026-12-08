#!/usr/bin/env sh
# Regenerate the documentation rule catalog from the plut catalog.
#
# The docs sidebar reads docs/src/rule-catalog.json. A test in plut-rules fails when the
# checked-in file and the catalog disagree, so run this after adding or renumbering a rule.
#
# Usage: rule-catalog.sh
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

cargo run --quiet -- --list-rules --format json > docs/src/rule-catalog.json
echo "wrote docs/src/rule-catalog.json"
