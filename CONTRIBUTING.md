# Contributing

Thanks for helping.
This page covers the development setup; user-facing detail is in the [reference](docs/reference.md), and rules for coding agents are in [AGENTS.md](AGENTS.md).

## Branches

Development happens on `dev`; branch from it and open pull requests against it.
`main` holds only the runtime tree that a plugin install fetches, published from `dev` by `.github/workflows/publish-runtime.yml` after the checks pass.
The tree's contents are listed in `scripts/build-release-tree.py`; tests, the evaluation corpus, the probe and research notes stay on `dev`.
Every merge into `dev` runs the publish workflow, but `main` advances only when the checks pass and the committed gate record verifies (see Gate record, below). Run the full suite on a Mac (below) before merging a change that touches the runtime.

### One-time cutover (maintainer)

`main` must start as a parentless commit, so no release carries dev history (and the held-out corpus) behind it:

1. Push the current development tip as `dev`; set branch protection and required checks on `dev`.
2. Build the tree: `python3 scripts/build-release-tree.py /tmp/ca-release`.
3. In a fresh clone: `git switch --orphan release`, replace the working tree with `/tmp/ca-release` (minus `.context-audit-release`), commit, and force-push it to `main`.
4. Let `github-actions[bot]` push to `main` (rulesets may block it); keep `main` the default branch.
5. Fresh-clone `main`, install the plugin from it, and confirm a hook fires. Confirm Dependabot opens PRs against `dev`.

The force-push in step 3 does not erase old objects from GitHub; anyone with the old SHAs can still fetch them.
Keeping the held-out set fully private needs a separate repository.

## Setup

You need Python 3.13 or newer and [`uv`](https://docs.astral.sh/uv/).
The package itself has no runtime dependencies; keep it standard-library only.

```sh
uv sync
```

## Checks

Run these before sending any change:

```sh
uv run pytest -q && uv run ruff check . && uv run ruff format --check . && uv run ty check
```

The same checks, plus file hygiene, shellcheck, actionlint and zizmor, run as [prek](https://github.com/j178/prek) hooks; CI runs them on every pull request.
Install [prek](https://github.com/j178/prek) (`uv tool install prek`) and `shellcheck`, then run `prek install` to check staged files at each commit, or `prek run --all-files` to check everything.
The ruff hooks apply fixes. In CI, pytest prints no tracebacks, so held-out text never reaches the log; rerun a failing test locally to see why.
CI runs on Linux and deselects `perf` tests (wall-clock budgets); tests that launch the probe sandbox skip without macOS `sandbox-exec`. `tests/test_pi_extension.py` needs Node 23.6 or newer on `PATH` and is skipped without it. Run the full suite on a Mac before release.

For any change to `context_audit/`, `hooks/`, `bin/`, or `evaluation/`, also run the release gates (see [evaluation/README.md](evaluation/README.md)):

```sh
uv run python -m evaluation.gates
```

The gates run every corpus set through its entry point and score it.
The held-out gates report `not measured`, and the run fails, when `evaluation/heldout/` files are absent.
The "seeded warning investigated end to end" gate needs a probe receipt for the current build: any change to `context_audit/*.py`, `hooks/hooks.json`, `bin/*`, `package.json`, or `extensions/*.ts` changes the build digest.
To refresh it, write receipts to a state directory and point the gates at them:

```sh
CONTEXT_AUDIT_HOME=runs/receipts uv run python -m probe --receipts
uv run python -m evaluation.gates --receipts runs/receipts/receipts.json
```

### Gate record (required to publish)

CI cannot make the live probe run, so it does not rerun the gates. Instead, the publish job runs `uv run python -m evaluation.gate_record verify`, which needs a committed `evaluation/gate-record.json` that passed and was taken on exactly the files being published.
The record binds to a digest, taken when the gate run begins, of every tracked file the release builder ships (README and `docs/reference.md` included) plus `evaluation/`, `probe/`, `scripts/` and `.github/`, with each file's executable bit. Any change there, docs included, needs a fresh record. A docs-only change leaves the build digest alone, so the probe receipt stays valid and only the gates need rerunning.
After the change is otherwise final, run the gates with `--record` and commit the record with it:

```sh
uv run python -m evaluation.gates --receipts runs/receipts/receipts.json --record
git add evaluation/gate-record.json
```

A missing, stale, or failing record stops the publish; the change still lands on `dev`.

## Layout

| Path | What it holds |
| --- | --- |
| `context_audit/` | The package: inventory, text normalization, feature detectors, rules, the hook, the CLI, and the optional decider client. |
| `hooks/`, `bin/` | The plugin's hook definitions and `sh` launchers. |
| `extensions/` | The pi extension, a TypeScript module pi loads in-process; it feeds the same hook launcher. |
| `skills/auditing-third-party-context/` | The audit skill. It is executed by a model, so treat its wording as code. |
| `evaluation/` | The labelled corpus, the release gates, and experiments. See [evaluation/README.md](evaluation/README.md). |
| `.codex-plugin/`, `.agents/plugins/` | Codex plugin manifest and repository marketplace. |
| `hooks/codex.json` | Codex hook registration for the shared runtime. |
| `probe/` | A development tool that runs the real `claude` or `pi` against fixtures to learn what hooks and the extension see. |
| `docs/research/` | Measurements, probe observations, and rulings. |
| `tests/` | The test suite. |

## The evaluation corpus

The corpus is the yardstick for every detector change.

- It is frozen: a corpus file changes only in a commit whose message begins `corpus:` and says why.
- After a permitted change, regenerate the manifest with `uv run python -m evaluation.schema --write-manifest`.
- Held-out sets under `evaluation/heldout/` are scored by `evaluation.gates`, which prints ids and counts, never text, and by the decision-model experiments below only with the owner's say-so.
  Reading held-out text to fix a miss spends that set: say so wherever its numbers are reported.
- Use the invented provider names listed in `evaluation/README.md`; never a real company or product.

## Decision-model experiments

`evaluation/jev_compare.py` and `evaluation/jev_windows.py` compare the scanner with a System One decision model.
They call TypeSafe's hosted API (`https://api.typesafe.ai`) with `TYPESAFE_API_KEY`, sending corpus text.
Get the owner's approval and a request budget before any run that makes new requests, and set `--cap` to that budget.
Every request and response is cached under `runs/`, input text included, so a rerun with `--cap 0` spends nothing and scores only cached items.
Running them on `--sets heldout` sends and caches held-out text; do that only when the owner has agreed to spend that set.
`jev_windows.py` builds its requests with `context_audit.decider`, so its numbers measure the shipped questions.

## Testing the Codex plugin locally

Use a disposable Codex home to check marketplace installation without changing your settings:

```sh
codex_test_home="$(mktemp -d)"
CODEX_HOME="$codex_test_home" codex plugin marketplace add .
CODEX_HOME="$codex_test_home" codex plugin add context-audit@context-audit
```

The test suite exercises Codex hook payloads and rollout lookup with synthetic data. The probe below measures Claude Code and pi, not Codex.

## The probe

`probe/` runs the installed `claude` against local fixtures to find out what Claude Code hooks actually see and can do.

```sh
uv run python -m probe                      # every scenario
uv run python -m probe --only result-text   # one scenario; --only may be repeated
uv run python -m probe --report             # also rewrite docs/research/ results
CONTEXT_AUDIT_HOME=<state dir> uv run python -m probe --receipts   # write capability receipts
```

It spends no model quota: a local stand-in answers in place of the model endpoint, with a synthetic API key.
Each run uses a disposable profile, a temporary working directory outside your home, and a macOS sandbox that blocks outbound network traffic except loopback.
It needs macOS with `sandbox-exec`, and stops rather than run without it.
Raw evidence for each run is under `runs/`, which is not committed.

Each packaged Claude Code scenario first runs a benign tool as a control. The baseline must
deliver exactly one result and fully scan it, except for the over-budget control, which must
record one partly scanned result. Findings, owner messages, model notes, and notifications
fail the control. A failed control makes the scenario inconclusive.

### pi

```sh
uv run python -m probe --host pi                          # every pi scenario
uv run python -m probe --host pi --only pi-error          # one; routing always runs first
CONTEXT_AUDIT_HOME=<state dir> uv run python -m probe --host pi --receipts
```

`--host pi` runs the installed `pi` in the same sandbox, against the same stand-in (configured as a provider in `models.json`).
It builds the release tree with `scripts/build-release-tree.py` and installs it with `pi install` into a fresh agent directory for each run, so the scenarios exercise the extension and hook as users get them; each run also has its own `CONTEXT_AUDIT_HOME`.
The sandbox also hides the real `~/.pi/agent` (settings, sessions, credentials), leaving readable only the `install/` and `bin/` directories pi runs from. Before pi first runs, `pi-isolation` checks this by listing directories only (it never opens a file there); then `pi-routing` checks that every request went to the stand-in. Nothing else runs unless both are shown.
Every other scenario has a baseline run first: a benign tool for the scan scenarios (its result must be scanned, and it may leave review findings only), the same directive with no package installed for the warning scenarios, and the same run on the normal `PATH` for the no-Python scenario. A baseline that is not clean makes its scenario inconclusive.
Review findings can come from the server's imperative tool description quoted by `tool_search`. The two large-result baselines require zero review findings because the hook strips pi's verified full-output note.
`pi-result-extension-tool` and `pi-mcp-replacement` also load `probe/pi_extensions/proxy.ts`, a second extension whose `proxy_lookup` tool returns canned text; in the second it registers `/mcp`, so pi leaves its own MCP support off. Each is inconclusive unless pi offered the model `proxy_lookup` and, respectively, some or no `mcp__` tool, and their baselines require zero review findings too. The `mcp-replacement` receipt's exposure is the one configured for the run (`direct`), though no MCP tool is exposed in it.
pi receipts are written beside Claude Code receipts, each naming its host, pi version, frontend (`tui`, `rpc`, `print`, `json`) and MCP exposure (`codemode`, `deferred`, `direct`).

## Commits

Use [conventional commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `chore:`, and `corpus:` for corpus changes).
