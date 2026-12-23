---
title: "VS Code"
description: "Install the Plut extension, point it at a binary and read the same client-to-server findings in the editor."
---

The [Plut extension](https://github.com/XopoIII/vscode-plut) starts `plut lsp` and shows
the analyzer's findings as you edit a Luau file. It reports the same rules as the command
line, in the same run context, and changes nothing in the project.

## Install

The extension is distributed as a `.vsix` attached to its
[releases](https://github.com/XopoIII/vscode-plut/releases), not through the Visual Studio
Marketplace:

```sh
code --install-extension plut.vsix
```

Then open a Roblox or Luau project. The extension finds `plut` in this order:

1. `plut.server.path`, when it is set;
2. `plut` on `PATH`, which is where Rokit puts it;
3. a release binary downloaded into the extension's storage.

The downloaded archive is checked against the SHA-256 published next to it. A
GUI-launched editor does not always inherit the shell `PATH`, so the download is the
normal path on a desktop machine.

## Settings

| Setting | Default | Meaning |
| --- | --- | --- |
| `plut.server.path` | empty | Path to the `plut` binary. |
| `plut.server.version` | `latest` | Release tag to download. Pin it to keep every machine on the same analyzer. |
| `plut.server.autoDownload` | `true` | Download a release when `plut` is not on `PATH`. |

The `latest` copy is refreshed after 24 hours; a pinned tag is never replaced.

## What it reports

- File-level rules for the open buffer, updated as you type, using the project model and
  `plut.toml` (`[rules]`, `[semantics]`, `[taint]`) for the document's run context.
- Inline suppression comments on the open buffer, including unsaved edits.
- A project scan when the server starts, when a file is saved and when the config,
  sourcemap or project files are saved, so cross-module rules see the saved tree and apply
  suppressions, `plut-triage.json` and `plut-baseline.json` like the command line.
- Hover on a finding: the rule, its severity and a link to its documentation page.
- Code actions: the machine-applicable edits a rule attached, labelled with their safety
  level (`safe`, `migration` or `review`). The editor shows them when it supports quick
  fixes.

Cross-module rules read files from disk. An unsaved buffer is covered by the file-level
rules only until it is saved; the same boundary is listed in
[known limitations](/Plut/guides/limitations/).

## Commands

- **Plut: Restart the language server** after changing a setting.
- **Plut: Scan the project** opens a terminal at the project root.
- **Plut: Install the CLI** offers Rokit, Cargo or the release download.

## Run it next to luau-lsp and selene

The extension does not replace either tool. `luau-lsp` owns types and completions,
`selene` owns style, and Plut owns the client-to-server boundary. A project can run all
three; the [comparison page](/Plut/guides/comparison/) states where each one stops.
