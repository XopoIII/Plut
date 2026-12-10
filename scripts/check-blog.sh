#!/usr/bin/env sh
# Checks the blog posts before the site is built.
#
# The blog is the part of the site that search engines and coding agents read first, so a
# missing excerpt or a dead internal link is a site defect, not a typo. The link validator
# catches a broken URL; this script catches the front matter and the shape a post needs to
# be useful. It runs before `npm run build`, so the failure is local and readable.
#
# Usage: check-blog.sh
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

BLOG=docs/src/content/docs/blog
status=0

fail() {
    echo "check-blog: $*" >&2
    status=1
}

strip_quotes() {
    printf '%s' "$1" | sed 's/^"//; s/"$//'
}

field() {
    sed -n "s/^$1: *//p" "$2" | head -n 1
}

today=$(date +%Y-%m-%d)
titles=""

for file in "$BLOG"/*.md; do
    [ -f "$file" ] || continue
    name=$(basename "$file")

    case "$name" in
        [a-z0-9]*.md) ;;
        *) fail "$file: the filename must start with a lowercase letter or digit" ;;
    esac

    if ! printf '%s' "$name" | grep -Eq '^[a-z0-9]+(-[a-z0-9]+)*\.md$'; then
        fail "$file: the filename must be kebab-case"
    fi

    if [ "$(head -n 1 "$file")" != "---" ]; then
        fail "$file: a post must start with front matter"
        continue
    fi

    title=$(strip_quotes "$(field title "$file")")
    excerpt=$(strip_quotes "$(field excerpt "$file")")
    description=$(strip_quotes "$(field description "$file")")
    date=$(field date "$file")

    if [ -z "$title" ]; then
        fail "$file: front matter has no title"
    elif [ "${#title}" -gt 70 ]; then
        fail "$file: the title is ${#title} characters; keep it at 70 or fewer"
    fi

    if [ -z "$excerpt" ]; then
        fail "$file: front matter has no excerpt"
    else
        length=${#excerpt}
        if [ "$length" -lt 80 ] || [ "$length" -gt 160 ]; then
            fail "$file: the excerpt is $length characters; use 80-160"
        fi
    fi

    if [ -n "$description" ] && [ "$description" != "$excerpt" ]; then
        fail "$file: description and excerpt must say the same thing"
    fi

    if ! printf '%s' "$date" | grep -Eq '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'; then
        fail "$file: the date must be YYYY-MM-DD"
    elif [ "$date" \> "$today" ]; then
        fail "$file: the date $date is in the future"
    fi

    if ! grep -q '](/Plut/rules/' "$file"; then
        fail "$file: link at least one rule page"
    fi

    if ! grep -Eq '\]\(/Plut/(guides|getting-started)/' "$file"; then
        fail "$file: link at least one guide or getting-started page"
    fi

    titles="$titles$title
"
done

duplicates=$(printf '%s' "$titles" | sed '/^$/d' | sort | uniq -d)
if [ -n "$duplicates" ]; then
    fail "duplicate titles:
$duplicates"
fi

if [ "$status" -ne 0 ]; then
    echo "" >&2
    echo "The blog is part of the product. Fix the posts above." >&2
fi

exit "$status"
