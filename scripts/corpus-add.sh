#!/usr/bin/env sh
# Add a public project to a corpus TSV with a pinned commit.
#
# The repository and the commit are columns 2 and 3 of every corpus file, so the first
# argument is the corpus, the second is the repository, and the rest are the other
# columns in order. For example:
#
#   corpus-add.sh precision Sleitnick/RbxUtil a "utility modules"
#   corpus-add.sh vulnerable Zalamancer/farm GB101 . ServerScriptService/DataStore.lua "client chooses the price"
#   corpus-add.sh places my-place owner/repo "path/to/game.rbxl" "2018, horror map"
#   corpus-add.sh standalone luneblox owner/repo . clean "web framework"
#
# The script refuses a private repository, a project with no detected license (unless
# --allow-no-license), an oversized project (unless --allow-large) and a repository that
# is already in the file. Pass --dry-run to print the row without writing it.
#
# Requires an authenticated `gh`. Nothing is downloaded here: the fetch script does that.
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

TAB=$(printf '\t')

usage() {
    sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
}

die() {
    echo "corpus-add: $*" >&2
    exit 1
}

dry_run=false
allow_no_license=false
allow_large=false
while [ "$#" -gt 0 ]; do
    case "$1" in
        --dry-run) dry_run=true ;;
        --allow-no-license) allow_no_license=true ;;
        --allow-large) allow_large=true ;;
        -h|--help) usage ;;
        --) shift; break ;;
        -*) die "unknown option '$1'" ;;
        *) break ;;
    esac
    shift
done

[ "$#" -ge 3 ] || usage
corpus=$1
repo=$2
shift 2

case "$repo" in
    */*) ;;
    *) die "repository '$repo' is not owner/name" ;;
esac

case "$corpus" in
    precision) file=corpus.tsv; fetch="sh scripts/fetch-corpus.sh"; measure="PLUT_ALL_RULES=1 sh scripts/corpus-report.sh" ;;
    vulnerable) file=vulnerable.tsv; fetch="sh scripts/fetch-vulnerable.sh"; measure="sh scripts/vulnerable-report.sh" ;;
    places) file=place-corpus.tsv; fetch="sh scripts/fetch-places.sh"; measure="sh scripts/place-report.sh" ;;
    standalone) file=standalone.tsv; fetch="sh scripts/fetch-standalone.sh"; measure="sh scripts/standalone-report.sh" ;;
    gb117) file=gb117-corpus.tsv; fetch="sh scripts/fetch-gb117.sh"; measure="sh scripts/gb117-report.sh" ;;
    gb118) file=gb118-corpus.tsv; fetch="sh scripts/fetch-gb118.sh"; measure="sh scripts/gb118-report.sh" ;;
    *) die "unknown corpus '$corpus' (precision, vulnerable, places, standalone, gb117, gb118)" ;;
esac
[ -f "$file" ] || die "$file does not exist"

command -v gh >/dev/null 2>&1 || die "gh is required to resolve the commit and the license"

info=$(gh api "repos/$repo" --jq '[.visibility, (.license.spdx_id // "none"), .size, .archived] | @tsv') \
    || die "cannot read repository '$repo'"
visibility=$(printf '%s\n' "$info" | cut -f1)
license=$(printf '%s\n' "$info" | cut -f2)
size=$(printf '%s\n' "$info" | cut -f3)
archived=$(printf '%s\n' "$info" | cut -f4)

[ "$visibility" = public ] || die "$repo is $visibility; a corpus holds public projects"
case "$license" in
    none|NOASSERTION)
        $allow_no_license \
            || die "$repo has no detected license; check it, then pass --allow-no-license"
        ;;
esac
limit=${CORPUS_MAX_KB:-307200}
if [ "$size" -gt "$limit" ] && ! $allow_large; then
    die "$repo is ${size}KB, over the ${limit}KB limit; pass --allow-large if it is worth it"
fi
[ "$archived" = false ] || echo "corpus-add: warning: $repo is archived" >&2

commit=$(gh api "repos/$repo/commits/HEAD" --jq .sha) || die "cannot resolve the HEAD commit of '$repo'"
printf '%s' "$commit" | grep -Eq '^[0-9a-f]{40}$' || die "unexpected commit '$commit'"

existing=$(awk -F"$TAB" -v repo="$repo" '$2 == repo { print NR ": " $0 }' "$file")
if [ -n "$existing" ]; then
    echo "corpus-add: $repo is already in $file" >&2
    echo "$existing" >&2
    exit 1
fi

first=$1
shift
row="$first${TAB}$repo${TAB}$commit"
for field in "$@"; do
    row="$row$TAB$field"
done

printf '%s\n' "$row"
if $dry_run; then
    echo "corpus-add: dry run, not written to $file" >&2
else
    if [ -s "$file" ] && [ "$(tail -c 1 "$file" | od -An -t x1 | tr -d ' ')" != "0a" ]; then
        printf '\n' >> "$file"
    fi
    printf '%s\n' "$row" >> "$file"
    echo "corpus-add: appended to $file" >&2
fi

echo "next:" >&2
echo "  $fetch" >&2
echo "  $measure" >&2
