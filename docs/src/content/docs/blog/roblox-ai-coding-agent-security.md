---
title: "Let your coding agent run the security scan"
date: 2026-12-10
excerpt: "Plut speaks MCP on stdio, so an agent can scan, read a finding, change the code and scan again. The analyzer stays deterministic."
description: "Plut speaks MCP on stdio, so an agent can scan, read a finding, change the code and scan again. The analyzer stays deterministic."
tags:
  - agents
  - mcp
authors:
  - xopoiii
---

A coding agent is good at reading a file, changing it and running a command. It is not a
security oracle. Plut gives the agent a deterministic result to work from: the findings the
analyzer decided, with the rule, the path, the line and the suggested fix.

`plut mcp` is a Model Context Protocol server on stdio. It exposes two tools:

| Tool | Result |
| --- | --- |
| `plut_scan` | The findings, with rule, path, line, message and suggested fix. |
| `plut_metrics` | Raw lines, cyclomatic complexity, MI and Halstead, as an advisory report. |

The server is newline-delimited JSON-RPC 2.0. It does not call a model and it does not
invent a finding. The agent gets the same answer the command line would give.

## The configuration

```json
{
  "mcpServers": {
    "plut": {
      "command": "plut",
      "args": ["mcp"]
    }
  }
}
```

The agent can scan a Roblox project, a plain Luau tree, a LuneBlox project or a Lute project.
Custom rules in `.plut/rules/` run in the same scan, so the agent sees the project's own
checks too.

## A loop that works

1. The agent calls `plut_scan` on the project.
2. It reads the finding and the rule page, not just the message.
3. It changes the handler and runs the scan again.
4. The finding disappears or changes; the agent reports the result.

The important part is step 2. A finding says "the client value reaches the write"; it does
not say the code is exploitable. The rule page states what the analyzer follows and what it
deliberately ignores. An agent that skips that page will happily add a guard that does not
guard anything.

## The prompt output

For a terminal or a review comment, `plut . --format prompt` renders the findings as an
agent-ready prompt. It keeps the same facts as the human output and adds the context an
agent needs to act. It is not a second opinion; it is the same scan in a different shape.

```sh
plut . --format prompt
```

## What the agent cannot do

- It cannot prove the game is secure. A quiet scan is a quiet scan.
- It cannot see runtime state, a live exploit or a server that is already compromised.
- It cannot decide whether a feature should trust a value. That is a design decision.
- It cannot replace the official Roblox security guidance.

The useful division is: the analyzer finds the shape, the agent edits the code, and a person
decides whether the trust model is right.

The [MCP guide](/Plut/guides/mcp/) has the protocol details, and
[Coding agents](/Plut/guides/coding-agents/) shows the workflow with a real scan. The
[rule catalog](/Plut/rules/) is the reference the agent should read before it changes a
handler.
