---
title: MCP
description: Let a coding agent scan a project through the Model Context Protocol.
---

`plut mcp` is a Model Context Protocol server on stdio. It exposes four tools:

| Tool | Result |
| --- | --- |
| `plut_scan` | Active findings with rule, path, line, message and suggested fix, plus counts of suppressed, triaged and baselined findings. Inline suppressions, `plut-triage.json` and `plut-baseline.json` next to the project are applied like the command line; an optional `config` argument selects another `plut.toml`. |
| `plut_metrics` | Raw lines, cyclomatic complexity, MI and Halstead, as an advisory report. |
| `plut_explain_rule` | A built-in rule's id, name, summary, severity, confidence, CWE, targets, contexts and default switch. |
| `plut_trace` | The `plut trace` text: seeded handlers, call arguments with taint and tags, sanitizers. |

The server speaks newline-delimited JSON-RPC 2.0. It is deterministic: the agent receives
what the analyzer decided, not a model's opinion about the code. A scan that hides a
finding through a suppression comment, triage entry or baseline reports the count, while
the hidden finding is not in `findings`.

```json
{
  "mcpServers": {
    "plut": { "command": "plut", "args": ["mcp"] }
  }
}
```

The path can be any project Plut supports: Roblox, plain Luau, LuneBlox or Lute. An agent
can scan, read a finding, change the code and scan again. The metrics tool is for choosing
where to read first; it does not create findings. A scan includes custom rules when the
project has them, so an agent sees the same result as the command line.
