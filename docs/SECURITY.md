# Security Scanning

SD security scanning is entrypoint-first and evidence-labeled. It is meant to help an agent or reviewer decide where to investigate next.

## Outputs

`sd sec` writes:

```text
<target>/.sd/security-entrypoints.json
<target>/.sd/SECURITY_SCAN_REPORT.md
```

The JSON file is for automation. The Markdown report is for people.

## Entrypoints

Security entrypoints are external input surfaces, not merely startup functions.

Examples:

- HTTP routes
- WebSocket endpoints
- RPC services and methods
- XML parser ingress points
- package CLI bins

SD intentionally does not treat `main` functions, package scripts, or shell launchers as security entrypoints by themselves. They are startup clues.

## Dangerous Behavior

SD records dangerous behavior when the current extractor can identify relevant AST-backed call sites.

Examples:

- command execution
- file write/delete/move
- dynamic evaluation
- deserialization
- XML parsing

For Go, SD can identify common sensitive calls such as:

- `exec.Command`
- `exec.CommandContext`
- `os.WriteFile`
- `os.CreateTemp`
- `os.Remove`
- `os.RemoveAll`
- `os.Rename`

## Runtime Probe Plan

When SD sees an entrypoint and dangerous behavior in a related scope, it writes runtime probe candidates. These are instructions for a later isolated runtime test.

Probe candidates are not vulnerabilities by themselves. A human or agent must still verify:

- reachability
- authentication and authorization
- input control
- validation and sanitization
- side effects
- environment assumptions

## Confidence Labels

- `real-ast`: parser-backed evidence.
- `real-call-chain`: proven by a real call graph or equivalent.
- `rule-match`: high-signal static rule without a proven path.
- `heuristic`: useful suspicion, not parser proof.
- `unknown`: unsupported or not checked.

If SD cannot prove a cross-file call chain, it must not label it as `real-call-chain`.

## Recommended Security Workflow

1. Run `sd scan`.
2. Open `.sd/tree-sitter-graph.html`.
3. Run `sd sec`.
4. Read `.sd/SECURITY_SCAN_REPORT.md`.
5. Investigate entrypoints and dangerous behavior with language-native tools.
6. Validate reachability in an isolated environment.
7. Only then write concrete findings.
