# Usage Guide

This guide explains how to run SD against a project and how to interpret the command output.

## Basic Flow

Run the full flow:

```bash
./sd /path/to/project
```

The default command runs:

1. `init`
2. `scan`
3. `sec`
4. `review`

Use JSON output when another tool or agent needs structured results:

```bash
./sd --json all /path/to/project
```

## `init`

```bash
./sd init /path/to/project
```

`init` checks whether the target is a Git repository. If Git is missing, SD initializes it. Then SD writes a recovery ledger with:

- repository root
- branch and HEAD when available
- recent restore commands
- working tree status
- a reminder not to reset or revert unowned changes

If a supported agent rule file already exists, SD writes the managed ledger block there. Otherwise it writes:

```text
<target>/.sd/recovery-ledger.md
```

## `scan`

```bash
./sd scan /path/to/project
```

`scan` collects:

- project instruction files
- language manifests
- test commands
- available security tools
- Tree-sitter parser readiness
- AST inventory
- graph artifacts

Main artifacts:

```text
<target>/.sd/ast-symbols.json
<target>/.sd/tree-sitter-graph.json
<target>/.sd/tree-sitter-graph.html
<target>/.sd/TREE_SITTER_GRAPH_REPORT.md
```

## `sec`

```bash
./sd sec /path/to/project
```

`sec` reuses `.sd/ast-symbols.json` when present. It detects external input surfaces and dangerous behavior, then writes:

```text
<target>/.sd/security-entrypoints.json
<target>/.sd/SECURITY_SCAN_REPORT.md
```

Security output is a handoff for investigation. It is not exploit proof.

## `review`

```bash
./sd review /path/to/project
```

`review` prepares a structured review frame:

- chief planner
- executor
- dialectical supervisor
- chief planner synthesis

Attach a patch, plan, or implementation evidence for concrete review.

## Dependency Isolation

Prefer `./sd` or `scripts/sdctl-run.sh`. The wrapper installs parser packages into an SD-owned cache environment, not into the target project.

Direct Python use is acceptable when the environment is already prepared:

```bash
python scripts/sdctl.py scan /path/to/project
```
