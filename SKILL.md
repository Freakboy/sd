---
name: sd
description: Use when starting, scanning, securing, or reviewing a software project with Codex or other coding agents; when project instructions such as AGENTS.md, CLAUDE.md, GEMINI.md, Cursor, Copilot, Windsurf, Aider, OpenCode, or README guidance must be reconciled before coding; when Git initialization, recovery notes, multi-agent dialectical validation, Tree-sitter AST symbol artifacts, or real AST/call-chain security analysis is required.
---

# SD

## Overview

SD is a programming start controller. Use it to establish project truth before coding, initialize or inspect Git safely, reconcile multi-tool agent rules, generate Tree-sitter-backed scan artifacts, keep user-facing behavior simple while making code professional, and validate work through a planner-executor-dialectical-supervisor loop.

## Iron Laws

- Do not edit project code before reading the relevant project instruction files.
- Do not edit project code before checking Git state and identifying user-owned changes.
- Do not claim completion without a verification path or an explicit unverifiable-risk note.
- Do not revert or overwrite user changes unless the user explicitly requests it.
- Do not build a large framework for a small feature.
- Do not call regex or text matching "AST", "call-chain", "data-flow", or "taint" analysis.
- Escalate security review for command execution, file writes, network access, auth, deserialization, SQL, template rendering, secrets, and sandbox boundaries.
- Run every SD flow through: chief planner -> executor -> dialectical supervisor -> chief planner synthesis.

These laws are strict by default. If a user authorizes an exception, state the exception and its risk before proceeding.

## Workflow

For every `init`, `scan`, `sec`, `review`, or coding task:

1. Chief planner: read the user goal, project instructions, Git state, manifests, and available verification commands. Define scope, risks, and success criteria.
2. Executor: perform the planned inspection, scan, implementation, or test run. Prefer glue programming with existing modules, libraries, CLIs, and project conventions.
3. Dialectical supervisor: challenge assumptions, rule conflicts, over-design, missing tests, unsafe file changes, and overstated security claims.
4. Chief planner synthesis: resolve disagreements, record evidence, mark unresolved risk, and decide whether to proceed, ask for authorization, or stop.

If subagents are available, use separate agents for executor and supervisor. If not, run the roles as separate passes and label the conclusions.

## Commands

Use `/sd` as the short command entrypoint when available. It resolves to this skill's wrapper and then to `scripts/sdctl-run.sh`, which creates or reuses an isolated venv under `${XDG_CACHE_HOME:-$HOME/.cache}/sd` and installs the bundled requirements without changing the target project.

```bash
/sd [PATH]
/sd all [PATH]
/sd init [PATH]
/sd scan [PATH]
/sd sec [PATH]
/sd review [PATH]

scripts/sdctl-run.sh [PATH]
scripts/sdctl-run.sh all [PATH]
scripts/sdctl-run.sh init [PATH]
scripts/sdctl-run.sh scan [PATH]
scripts/sdctl-run.sh sec [PATH]
scripts/sdctl-run.sh review [PATH]
```

- default or `all`: run the full flow in order: `init`, `scan`, `sec`, then `review`.
- `init`: initialize Git when missing, inspect project rules, and write an SD recovery ledger to an existing matching platform rule file. If no rule file exists, do not create one; write `<PATH>/.sd/recovery-ledger.md` instead.
- `scan`: run full project intake: project rules, Git, language manifests, dependency surfaces, test commands, multi-language tree-sitter AST readiness, generic AST parsing for every recognized language with an installed grammar, deeper Python/JavaScript/TypeScript symbol extraction, rough same-file call edges, call-chain tool availability, broad risk inventory, and default artifacts in `<PATH>/.sd`: `ast-symbols.json`, `tree-sitter-graph.json`, `tree-sitter-graph.html`, and `TREE_SITTER_GRAPH_REPORT.md`.
- `sec`: run security-focused intake by reusing `<PATH>/.sd/ast-symbols.json` when present, otherwise parsing fresh; first confirm project entrypoints, then combine entrypoints with AST dangerous behavior evidence to produce runtime probe candidates for later AI environment setup/testing. Report dangerous APIs, dependency scanner availability, tree-sitter/Semgrep/CodeQL availability, source/sink candidates, and confidence labels.
- `review`: structure a multi-role review for an existing plan, patch, or implementation.

If the environment is already prepared, `python scripts/sdctl.py ...` is also acceptable. Prefer `sdctl-run.sh` for portable skill use because it manages Python dependencies explicitly.

## Dependency Management

Keep parser dependencies out of target projects and system Python. `scripts/sdctl-run.sh` installs `scripts/requirements-tree-sitter.txt` into an SD cache venv:

- `tree_sitter`
- `tree_sitter_python`
- `tree_sitter_javascript`
- `tree_sitter_typescript`
- `tree_sitter_go`
- `tree_sitter_rust`
- `tree_sitter_java`
- `tree_sitter_c`
- `tree_sitter_cpp`
- `tree_sitter_c_sharp`
- `tree_sitter_kotlin`
- `tree_sitter_bash`
- `tree_sitter_php`
- `tree_sitter_ruby`
- `tree_sitter_swift`
- `tree_sitter_scala`

Do not add these dependencies to the target repository unless the user explicitly wants project-owned tooling. Generated HTML, JSON, Markdown, and recovery artifacts are stored in the target project's `.sd` directory by default and remain usable without Python after creation.

SD owns exactly one generated data directory rule: ensure `.sd/` is present in the target project's `.gitignore` whenever SD writes recovery or scan artifacts. Do not add `data/`, `storage/`, or other project business data paths unless the user explicitly requests those project-specific ignores.

## Project Instructions

Search for project instruction files before coding:

- `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `README.md`, `CONTRIBUTING.md`
- `.cursorrules`, `.windsurfrules`, `.aider.conf.yml`, `.continue/config.json`
- `.github/copilot-instructions.md`, `.github/instructions/*.instructions.md`
- OpenCode or other local agent rule files when present

Resolve conflicts by priority: current user request, system/developer constraints, local project instruction files, repository docs, then inference. Prefer the more specific and safer rule when two local rules conflict. Report conflicts instead of silently averaging them.

## Recovery Ledger

`sd init` must create or update an `SD Recovery Ledger` in the appropriate platform rule file. The ledger records enough information for future agents to recover context:

- repository root, branch, Git initialization status, current HEAD when present
- recent important commits when present
- restore commands such as `git status`, `git log --oneline -5`, and `git diff`
- user-provided important-change notes when passed to the helper
- a reminder not to reset or revert unowned changes

Write the ledger to existing matching rule files when present. Otherwise write `.sd/recovery-ledger.md` and do not create a new rule file.

## Security

Security output must label confidence:

- `real-ast`: parsed AST from tree-sitter, language-native, Semgrep, CodeQL, or equivalent tooling
- `real-call-chain`: CodeQL, language indexer, compiler, or explicit graph output supports the chain
- `rule-match`: high-signal static rule without a proven call chain
- `heuristic`: file/text pattern, dependency inventory, or manual suspicion
- `unknown`: unsupported or unverified

Read `references/engineering-protocol.md` for the full operating protocol and `references/security-scan.md` before running or interpreting security scans.

Current helper implementation uses a multi-language tree-sitter framework: it inventories many source languages, labels parser readiness per language, parses every recognized language that has an installed grammar into `real-ast` records, extracts Python/JavaScript/TypeScript functions, classes, imports, dangerous calls, and same-file name-match call edges, and records generic AST structure for Go, Rust, Java, C, C++, C#, Kotlin, Shell, PHP, Ruby, Swift, and Scala. Unsupported languages remain explicit. Treat call edges as structural hints, not proven interprocedural data-flow.

`sd sec` must also write `<PATH>/.sd/security-entrypoints.json` containing entrypoint inventory, dangerous behavior inventory, and a runtime probe plan. A security entrypoint is an external input surface, not merely a process startup function: include HTTP routes, WebSocket endpoints, RPC services/methods, XML parser ingress points, and CLI bins when detectable. Treat `main` functions, package scripts, and shell launchers as setup/startup clues rather than security entrypoints. The probe plan is a handoff for a later AI agent to start the real app, invoke entrypoints with harmless controlled inputs, and validate reachability and side effects in an isolated environment.

**Not every skill requires all three types of resources.**
