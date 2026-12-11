---
title: Installation
description: Install Plut from a release, Rokit or source.
---

Plut ships as a prebuilt binary for Linux x86_64, macOS arm64/Intel and Windows x86_64, or
installs with Rokit, crates.io or Cargo. The built-in scan needs no runtime; custom rules
need `luneblox` on `PATH`. Start with the binary, then pin a release in CI.

## Prebuilt binary

Every [GitHub release](https://github.com/XopoIII/Plut/releases) carries a binary for
Linux x86_64, macOS arm64/Intel and Windows x86_64, with SHA-256 checksums. Download the archive
for the platform, unpack it and put `plut` on `PATH`.

## Rokit

Rokit writes the tool to the project manifest, so run `rokit init` first when the project
has no `rokit.toml` yet:

```sh
rokit init
rokit add XopoIII/Plut plut
plut --version
```

Rokit reads the release asset and finds the binary inside the archive.

## From crates.io

```sh
cargo install plut-cli
```

## From source

Rust stable is enough; the workspace declares its minimum supported version.

```sh
cargo install --git https://github.com/XopoIII/Plut
```

## VS Code

The [Plut extension](https://github.com/XopoIII/vscode-plut) runs `plut lsp` and shows the
same findings in the editor. It is distributed as a `.vsix` attached to its releases:

```sh
code --install-extension plut.vsix
```

The extension finds `plut` on `PATH` or downloads a release itself. See the
[VS Code guide](/Plut/guides/editor/).

## Requirements

- A Rojo project is optional. Plut generates a sourcemap with `rojo sourcemap` when
  Rojo is installed; without Rojo it reads `default.project.json`, then filename suffixes.
- The built-in scan needs no runtime.
- Custom rules need `luneblox` on `PATH`. A project without a rules directory never starts
  it.

## Custom rules

If the project keeps `*.luau` rules in `.plut/rules/`, Plut executes them
through `luneblox`. Add it to the project toolchain:

```sh
rokit add XopoIII/LuneBlox luneblox
```

Then commit `.plut/rules/`, and ignore only the generated sourcemap cache. See
[Custom rules](/Plut/guides/custom-rules/).

## Check the install

```sh
plut --version
plut --help
```
