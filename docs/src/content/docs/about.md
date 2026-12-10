---
title: About
description: Who maintains Plut, why it exists, and how its precision is measured.
---

Plut is maintained by [XopoIII](https://github.com/XopoIII). It is an original project,
released under MIT OR Apache-2.0, and it composes with the rest of the Roblox toolchain
instead of replacing it.

## Why it exists

Luau's built-in lints are about style and correctness. They do not follow a value from a
`RemoteEvent` handler to the state it writes. That gap is where most Roblox exploits live:
not in memory safety, but in a server that trusts an argument the client chose.

Plut reads the project, resolves which script runs on the server, which runs on the client
and which is shared, and reports the path from a client-controlled value to an operation
the server trusts. The finding names the source, the sink and the rule, so a reviewer can
decide whether the value is actually validated.

## What it does not claim

Plut is not a runtime anti-cheat, a sandbox or a replacement for server authority. It does
not prove that a game is secure, and it does not guess. A finding is a reason to read the
code; a quiet run is not proof that the code is safe. The [known limitations](/Plut/guides/limitations/)
page lists the shapes the analyzer deliberately leaves alone.

Precision is measured, not asserted. `plut precision` turns reviewed findings into a
per-rule table with a Wilson 95% interval, so a claim about precision carries its sample
size. The [precision guide](/Plut/guides/precision/) describes the method, and the
[rule catalog](/Plut/rules/) states the false-positive boundary of each rule.

## Contact

- Bug reports and feature requests: [GitHub issues](https://github.com/XopoIII/Plut/issues)
- Source and releases: [github.com/XopoIII/Plut](https://github.com/XopoIII/Plut)
- Documentation: [xopoiii.github.io/Plut](https://xopoiii.github.io/Plut/)
- More projects: [xopoiii.github.io](https://xopoiii.github.io/)
