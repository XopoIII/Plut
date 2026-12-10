#!/usr/bin/env sh
# Checks the built site: the assets a crawler needs and the blog routes in the sitemap.
#
# `npm run build` already fails on a broken internal link. This script checks the files that
# exist only after the build and that a search engine or a coding agent reads directly:
# robots.txt, llms.txt, the feed, the social image and the sitemap entries.
#
# Usage: check-site.sh
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

DIST=docs/dist
BLOG=docs/src/content/docs/blog
SITE=https://xopoiii.github.io/Plut
status=0

fail() {
    echo "check-site: $*" >&2
    status=1
}

for file in robots.txt llms.txt og.png favicon.svg blog/index.html blog/rss.xml sitemap-index.xml sitemap-0.xml; do
    if [ ! -s "$DIST/$file" ]; then
        fail "missing or empty $DIST/$file"
    fi
done

if [ -s "$DIST/sitemap-0.xml" ]; then
    if ! grep -q "$SITE/blog/" "$DIST/sitemap-0.xml"; then
        fail "the sitemap does not list the blog index"
    fi

    for file in "$BLOG"/*.md; do
        [ -f "$file" ] || continue
        slug=$(basename "$file" .md)
        if ! grep -q "$SITE/blog/$slug/" "$DIST/sitemap-0.xml"; then
            fail "the sitemap does not list /blog/$slug/"
        fi
    done
fi

if [ -s "$DIST/blog/rss.xml" ]; then
    if ! grep -q "$SITE/blog/" "$DIST/blog/rss.xml"; then
        fail "the feed does not contain a blog URL"
    fi
fi

if ! grep -q 'application/ld+json' "$DIST/blog/index.html"; then
    fail "the blog index has no structured data"
fi

if ! grep -q '"BlogPosting"' "$DIST/blog/how-to-protect-your-roblox-game/index.html"; then
    fail "a post has no BlogPosting structured data"
fi

if ! grep -q '"FAQPage"' "$DIST/index.html"; then
    fail "the home page has no FAQPage structured data"
fi

if ! grep -q "$SITE/og.png" "$DIST/index.html"; then
    fail "the home page has no og:image"
fi

if ! grep -q 'application/rss+xml' "$DIST/index.html"; then
    fail "the home page does not advertise the feed"
fi

if [ "$status" -ne 0 ]; then
    echo "" >&2
    echo "The built site is missing a file a crawler expects." >&2
fi

exit "$status"
