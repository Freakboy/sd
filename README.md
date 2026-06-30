# SD

[中文文档](README.zh-CN.md) | [Usage](docs/USAGE.md) | [Graph Guide](docs/GRAPH.md) | [Security](docs/SECURITY.md)

SD is a project start controller for coding agents that turns a cold repository into a mapped, recoverable, reviewable workspace.

Most agent failures do not start with bad code. They start earlier:

- The agent edits before reading the project's rules.
- Git state is unknown, so user changes get overwritten or mixed with generated artifacts.
- Static scans call text matches "AST", or call a same-file hint a "call chain".
- Security review finds sinks but misses the HTTP routes, CLI bins, or RPC methods that reach them.
- Graph output exists, but it is too abstract to answer: "Where are the real entrypoints and risks?"

SD is built for that uncomfortable first five minutes. It reads project instructions, checks Git, records recovery context, parses source with Tree-sitter-backed evidence, builds an offline graph, and writes security reports that clearly separate evidence from claims.

## What You Get

Run SD against a target project and it gives you:

- A recovery ledger so the next agent knows the repo, branch, status, and restore commands.
- A parser-backed AST inventory across common languages.
- An interactive graph that highlights files, routes, handlers, symbols, and dangerous calls.
- A security report that starts from external entrypoints instead of only listing suspicious APIs.
- Confidence labels such as `real-ast`, `heuristic`, and `real-call-chain`, so reports do not overclaim.
- Generated artifacts isolated under the target project's `.sd/` directory.

SD is deliberately honest about its limits. Current `calls` edges are structural hints, not complete cross-file call chains or taint analysis.

## Quick Start

Run the full flow against a project:

```bash
./sd /path/to/project
```

This is equivalent to:

```bash
./sd all /path/to/project
```

The wrapper creates or reuses an isolated Python environment under `${XDG_CACHE_HOME:-$HOME/.cache}/sd`, installs the bundled Tree-sitter dependencies there, and does not add parser dependencies to the target project.

You can also run the helper directly:

```bash
scripts/sdctl-run.sh all /path/to/project
python scripts/sdctl.py --json scan /path/to/project
```

## Commands

```bash
./sd [PATH]
./sd all [PATH]
./sd init [PATH]
./sd scan [PATH]
./sd sec [PATH]
./sd review [PATH]
```

- `all`: runs `init`, `scan`, `sec`, and `review`.
- `init`: initializes Git if missing and writes an SD recovery ledger.
- `scan`: inventories project instructions, manifests, test commands, parser readiness, AST artifacts, and graph artifacts.
- `sec`: inventories external entrypoints, dangerous behavior, and runtime probe candidates.
- `review`: prepares a multi-role review frame for a plan, patch, or implementation.

## Generated Artifacts

SD writes generated files to `<target>/.sd/`:

- `recovery-ledger.md`: project recovery context for future agents.
- `ast-symbols.json`: parser-backed AST and symbol inventory.
- `tree-sitter-graph.json`: graph data.
- `tree-sitter-graph.html`: offline interactive graph.
- `TREE_SITTER_GRAPH_REPORT.md`: graph summary.
- `security-entrypoints.json`: entrypoints, dangerous behaviors, and probe plan.
- `SECURITY_SCAN_REPORT.md`: human-readable security scan report.

SD also ensures `.sd/` is present in the target project's `.gitignore`.

## What SD Can Prove

SD separates evidence labels from conclusions:

- `real-ast`: parsed by Tree-sitter or another parser-backed mechanism.
- `real-call-chain`: backed by a real call graph, compiler index, CodeQL, or equivalent.
- `rule-match`: high-signal static rule without proven call chain.
- `heuristic`: useful suspicion from text, filenames, or inventory.
- `unknown`: not checked or unsupported.

Current graph `calls` edges are structural hints. They are not complete cross-file call chains and should not be treated as data-flow or taint proof.

## Documentation

- [Usage Guide](docs/USAGE.md)
- [Graph Guide](docs/GRAPH.md)
- [Security Scanning](docs/SECURITY.md)
- [中文说明](README.zh-CN.md)
- [docs 中文镜像](docs/zh-CN/README.md)

## Development

Run tests:

```bash
pytest -q
```

The test suite exercises Tree-sitter extraction, graph artifact generation, entrypoint detection, security report generation, and wrapper behavior.

## 中文简介

SD 是一个面向编码代理的项目启动控制器，用来解决“刚接手项目时最容易误判、误改、漏扫”的问题。它会读取项目规则、检查 Git 状态、生成恢复记录、用 Tree-sitter 扫描源码结构、输出交互式图谱，并生成安全入口点和风险报告。

默认文档以英文为主，中文说明见 [README.zh-CN.md](README.zh-CN.md)。
