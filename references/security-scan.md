# SD Security Scan Reference

## Principle

Never overstate static-analysis certainty. A text pattern is not AST. A matching dangerous API is not a proven exploit. A source and sink in the same repository are not a call chain unless a real graph or data-flow engine connects them.

## Analyzer Preference

Use available tools in this order:

1. CodeQL for supported compiled/queryable languages and real data-flow/call-graph queries.
2. Semgrep with language parsers and taint rules.
3. Tree-sitter for lightweight multi-language AST inventory and structural parsing.
4. Language-native AST/index tools, such as TypeScript compiler API, Python `ast`, Go tooling, Rust compiler/clippy, Java build/index tools.
5. Dependency scanners such as `npm audit`, `pnpm audit`, `pip-audit`, `cargo audit`, `govulncheck`, or ecosystem equivalents.
6. Heuristic file/text risk inventory when no parser is available.

Tree-sitter is the preferred default structural layer for `sd scan` because it is broad, fast, and honest: it can support `real-ast` evidence when a grammar is available, while still allowing SD to report unsupported languages without pretending text matches are AST results.

The bundled helper uses a multi-language tree-sitter framework: it inventories source languages broadly, reports parser readiness per language, parses every recognized language with an installed grammar into `real-ast` records, and currently extracts deeper symbols for Python, JavaScript, and TypeScript:

- functions and methods
- classes
- imports
- dangerous calls such as `os.system`, `subprocess.run`, `eval`, `exec`, `pickle.loads`, and `yaml.load`
- rough same-file call edges by matching call names to definitions

These rough call edges are useful triage hints, but they are not `real-call-chain` or data-flow proof.

For languages without a language-specific extractor, SD still records parser-backed generic AST evidence such as root node type, node counts, common node types, top-level node types, and parse-error status. The generic parser layer currently covers Go, Rust, Java, C, C++, C#, Kotlin, Shell, PHP, Ruby, Swift, and Scala when their grammar packages are installed. Unsupported languages must remain explicitly labeled instead of being treated as scanned.

`sd scan` writes AST and graph artifacts to `.sd` by default. `sd sec` should reuse `.sd/ast-symbols.json` when present so security analysis is based on the same parser-backed evidence as the project scan. If `sd sec` parses fresh, it should persist the AST artifact before producing security handoff output.

## Entrypoint-First Security Flow

Security scanning starts by confirming possible project entrypoints, then mapping parser-backed dangerous behavior to those entrypoints:

1. Inventory external input surfaces from manifests, protocol definitions, and AST-confirmed symbols: HTTP routes, WebSocket endpoints, RPC services/methods, XML parser ingress points, and CLI bins. Do not treat `main` functions, package scripts, or shell launchers as security entrypoints; they are setup/startup clues.
2. Inventory dangerous behavior from AST call sites: command execution, dynamic evaluation, deserialization, destructive file operations, and file access.
3. Build probe candidates by connecting an entrypoint to dangerous behavior in the same file and symbol when known.
4. Write `.sd/security-entrypoints.json` with entrypoints, dangerous behaviors, and runtime probe instructions for later AI environment setup and testing.

Runtime probe instructions are not exploit proof. They are structured handoff targets: start the app in an isolated environment, invoke each entrypoint with harmless controlled input, and record reachability, logs, status, and side effects.

## Confidence Labels

- `real-ast`: parser-backed evidence.
- `real-call-chain`: parser-backed graph, compiler index, CodeQL, or equivalent supports the path.
- `rule-match`: static rule matched, but full path is not proven.
- `heuristic`: useful suspicion from names, files, or text.
- `unknown`: unsupported or not checked.

## High-Risk Surfaces

Escalate review for:

- shell command execution
- file write/delete/move paths
- path traversal risks
- network calls and SSRF surfaces
- authentication and authorization checks
- secrets handling
- SQL, NoSQL, LDAP, template, and command injection
- deserialization and dynamic evaluation
- archive extraction
- server-side rendering and template engines
- sandbox, plugin, and extension boundaries

## Report Shape

Security findings should include:

- title
- affected file and symbol when known
- source, sink, and path evidence when known
- related entrypoint and runtime probe when known
- confidence label
- exploitability notes
- remediation
- verification command or reason verification is unavailable
