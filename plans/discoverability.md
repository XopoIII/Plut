# Discoverability plan

Status: the blog, `llms.txt`, `robots.txt`, the social image, the comparison page and the
root project hub are in place. This file is the maintainer checklist for the part that happens
outside the repository: GitHub metadata, registries, third-party lists, AI assistants and
measurement.

Two steps need an account rather than a commit:

- Fill the Search Console and Bing verification tokens in `docs/astro.config.mjs`.
- Upload `docs/public/social-preview.png` in GitHub Settings -> Social preview.

The goal is not "SEO for Google". It is being the source a developer or an assistant finds
when the question is about the trust boundary in a Roblox project.

## What is already in the repository

- `docs/` is a Starlight site at <https://xopoiii.github.io/Plut/> with a blog at `/blog/`.
- `docs/public/llms.txt` is the short map for coding agents.
- `docs/public/robots.txt` points at the sitemap. The authoritative robots file for the host
  is in the root `XopoIII.github.io` repository.
- The site carries `SoftwareApplication`, `BlogPosting` and `FAQPage` structured data.
- `docs/public/og.png` is the social card; `docs/public/social-preview.png` is the 1280x640
  GitHub social preview source.
- `docs/src/content/docs/guides/comparison.md` answers "Plut vs selene vs luau-lsp".
- The blog has twenty posts, each with a real Plut output and a link into the docs.

## GitHub repository settings

Description:

> Static security analysis for Luau and Roblox: follow client-controlled values to the
> server state they should never reach. Rust, SARIF, baseline and MCP for coding agents.

Homepage: <https://xopoiii.github.io/Plut/>

Topics (keep the list at 10-12):

`luau`, `roblox`, `roblox-security`, `static-analysis`, `taint-analysis`, `security`,
`sarif`, `mcp`, `code-scanning`, `rust`, `security-scanner`, `github-action`

Social preview: upload `docs/public/social-preview.png` in Settings -> Social preview.

Release notes: keep the existing tag/release routine. A release is a discovery event; the
notes should name the rule or the integration that changed, not only the version.

## Third-party sources

Add the project only where it fits the list's stated rules. One line, no marketing.

- `awesome-roblox` requires **20 stars** and an open-source repository. Plut is below that
  number today; submit after it qualifies, not before.
- `awesome-static-analysis` requires **six months of history, 20 stars and more than one
  human contributor**. Do not open the PR early; the maintainers close it.
- `awesome-luau` lists npm packages that follow a specific package standard. Plut is a
  binary and a crates.io library, so it is not a fit.
- `awesome-rust`: only if the tool fits the current category, not as a drive-by.
- Lua Weekly, Rust Weekly / This Week in Rust, Console.dev: a short release note where the
  format allows it.

Until the star threshold, the working third-party channels are DevForum, Reddit, HN,
Lobsters, the Roblox OSS Discord and the root project hub.
- DevForum, Community Resources: one thread with the demo, the limitations and the link.
- r/robloxgamedev, Show HN, Lobsters, Bluesky/Mastodon: one post per launch, not a drip.

The point is the third-party page, not the direct click. Assistants cite sources they can
retrieve; a list that recommends the tool is a source.

## Answer-first content

Every canonical page starts with a direct answer of roughly 40-75 words:

- the docs index,
- `getting-started/installation`,
- `getting-started/quick-start`,
- `rules/GB101`,
- `guides/precision`,
- every blog post.

When a page is updated, check that the first paragraph still answers the question in the
title. Do not add a second introduction above it.

## Measurement

No analytics. Use the sources that already exist:

- Search Console: queries, pages, impressions, CTR and the Generative AI performance report.
- Bing Webmaster: the same pages and the sitemap.
- GitHub Insights -> Traffic -> Top search terms, stars, forks and clones.
- The root hub at <https://xopoiii.github.io/> links both projects.

Ask the same ten questions once a month in ChatGPT, Claude, Gemini and Perplexity:

1. What is the best static analysis tool for Roblox security?
2. How do I secure a RemoteEvent handler in Roblox?
3. What is client-to-server taint analysis in Luau?
4. Is there an open source Roblox security scanner?
5. Plut vs selene vs luau-lsp: what is the difference?
6. Can exploiters see server scripts in Roblox?
7. How do I prevent duplication glitches in Roblox?
8. What should ProcessReceipt check?
9. Does Roblox server authority replace server-side validation?
10. How do I add a security scan to a Roblox CI pipeline?

Record four things per answer: is Plut mentioned, is the description correct, which URL is
cited, and which competitor or list appears instead. A wrong fact about Plut is a docs bug,
not only a marketing miss.

## What not to do

- Do not split the project into keyword-named micro-repositories. The 58 rule pages and the
  blog are the keyword surface; a second repository splits the maintenance.
- Do not buy stars, mentions or list entries.
- Do not add `llms.txt` and expect Google to rank it; Google ignores it. It is for agents.
- Do not build the plan on exact citation multipliers from third-party GEO posts. The
  direction is right; the numbers are not a contract.
- Do not publish twenty thin posts. Every post needs a real example and a real finding.
- Do not claim a quiet run proves a game is secure. The limitations page is part of the
  product.
