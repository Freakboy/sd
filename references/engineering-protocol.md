# SD Engineering Protocol

## Purpose

Use SD as the project start controller for agentic programming. The goal is to make the first move correct: read the project constitution, initialize or inspect Git, choose the smallest professional implementation path, and force dialectical validation before claiming success.

## Three-Role Loop

Every flow uses the same loop:

1. Chief planner: define scope, read instruction files, inspect Git, identify tests and risks.
2. Executor: perform the concrete work with existing project tools and glue code.
3. Dialectical supervisor: challenge the result from correctness, simplicity, safety, maintainability, and recovery angles.
4. Chief planner synthesis: resolve conflicts, state evidence, and decide next action.

Use real subagents when available. If not available, run the same roles as separate labeled passes.

## Project Constitution

Discover and reconcile project instructions before code edits:

- `AGENTS.md`
- `CLAUDE.md`
- `GEMINI.md`
- `.cursorrules`
- `.windsurfrules`
- `.aider.conf.yml`
- `.continue/config.json`
- `.github/copilot-instructions.md`
- `.github/instructions/*.instructions.md`
- `README.md`
- `CONTRIBUTING.md`

Conflict policy:

- Current user instruction wins over stored project guidance.
- System and developer constraints remain mandatory.
- More local, specific, and security-preserving rules beat broad advice.
- Report contradictions and the chosen rule.
- Suggest edits to stale rule files; do not rewrite project rules unless asked or the command is explicitly designed to update the SD managed ledger.

## Git and Recovery

`sd init` must initialize Git if the target directory is not already in a Git repository. After Git exists, record a recovery ledger:

- Prefer existing local rule files in this order: `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.github/copilot-instructions.md`, `.cursorrules`, `.windsurfrules`.
- If no rule file exists, do not create one; write `.sd/recovery-ledger.md`.
- Write only the managed `SD Recovery Ledger` block.
- Include repo root, branch, HEAD if present, recent commits if present, restore commands, and important-change notes.

The ledger is for restoration and cross-agent continuity. It is not a substitute for Git commits. When important changes are made, recommend committing them and then update the ledger with the commit hash or change note.

## Glue Programming

Prefer implementation paths in this order:

1. Existing project API or module.
2. Existing dependency already used by the project.
3. Mature external library that fits the stack.
4. Small local adapter with clear tests.
5. New subsystem only when the requirement truly needs one.

Keep the user-facing path simple. Keep internals typed, named, testable, and easy to delete.

## Output Standard

Every SD report should include:

- command or task goal
- project instruction files read
- Git state and recovery status
- evidence collected
- supervisor objections
- final synthesis
- next action or stop reason
