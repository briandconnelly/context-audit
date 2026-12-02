# Changelog

Notable changes to context-audit, newest first.
Versions follow [Semantic Versioning](https://semver.org/); before 1.0.0, a minor release may change behaviour or the report format.

## 0.2.0 (2026-12-02)

- **Vet before install.** `context-audit vet <dir>` scans a skill or plugin that no host has installed, and `context-audit vet --url https://github.com/OWNER/REPO` fetches a public GitHub repository at a pinned commit and scans it the same way; `--ref` and `--subpath` narrow the target, and `--plugin NAME` selects a plugin from the repository's Claude Code or Codex marketplace manifest when its source is a path inside the same repository. A result with no findings is not an installation clearance, and the report says so.
- **Candidate evidence.** Candidate stages are kept apart from the installed event log, which `vet` never writes; `context-audit show` prints the evidence for a candidate finding, and `vet --forget` removes a stage.
- **New exit status 6** for `vet`: no entry point of the candidate was assessed and no high finding was made. A high finding from a supporting file still exits 1.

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
