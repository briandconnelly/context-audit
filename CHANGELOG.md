# Changelog

Notable changes to context-audit, newest first.
Versions follow [Semantic Versioning](https://semver.org/); before 1.0.0, a minor release may change behaviour or the report format.

## 0.1.0 (2026-12-01)

First numbered release.

- **Audit of installed context.** `context-audit scan` inventories skills, commands, agents, plugin hook prompts and MCP servers, and the instruction files (`AGENTS.md`, `CLAUDE.md`) in the project and the directories above it. It reports findings and what it could not check.
- **Live monitoring.** Hooks scan MCP tool results and tool errors as they arrive and warn on screen with an ID to investigate. The plugin is warn-only: it never blocks a call or alters a tool result.
- **Three hosts.** Claude Code, Codex and pi. On pi it also scans the results of other extensions' tools, and MCP tool descriptions, parameter schemas and server instructions.
- **Closed report.** Reports and warnings carry IDs, labels and counts, never the flagged text; `context-audit show` prints the evidence in your own terminal.
- **Coverage receipts.** `status` and `scan` say which behaviours were verified for your host version and this build, and which were not.
- **Self-test** over shipped canaries and controls.
- **Optional second opinion** from a decision model you configure; off by default.

What is and is not scanned, and the detector's known limits, are in the [reference](docs/reference.md).
