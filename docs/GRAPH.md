# Graph Guide

SD generates an offline HTML graph at:

```text
<target>/.sd/tree-sitter-graph.html
```

The graph is designed for fast orientation, not formal proof.

## Node Types

- `project`: the scanned project root.
- `file`: a source file.
- `symbol`: a function, method, class, or route handler when extractable.
- `route`: an HTTP route or similar external entrypoint.
- `dangerous_call`: a security-sensitive API such as command execution or file write.
- `import`: an imported module or package when the language extractor records it.
- `call_target`: a call target that was seen but not resolved to a known local symbol.

## Edge Types

- `contains_file`: project to file.
- `contains_symbol`: file to symbol.
- `exposes_route`: file to route.
- `implemented_by`: route to handler.
- `uses_dangerous_call`: file to dangerous API.
- `imports`: file to import.
- `calls`: same-file structural call hint.

## Views

The graph has three modes:

- `All View`: shows the whole graph.
- `Path View`: emphasizes files, routes, route handlers, and route implementation edges.
- `Risk View`: emphasizes dangerous calls and files that use them.

Use the left sidebar to:

- search labels, paths, and node ids
- filter node types
- filter edge relations
- click nodes for local neighbor details

## How To Read It

Start with `Path View`:

```text
file -> route -> handler
```

Then switch to `Risk View`:

```text
file -> dangerous_call
```

Finally compare the two:

- Which files expose routes?
- Which files contain dangerous calls?
- Are route handlers and dangerous calls in the same file or symbol?
- Does the result require deeper call-chain validation?

## Important Limitations

Graph edges labeled `calls` are structural hints. They are useful for triage, but they are not complete project-level call chains.

Do not treat the graph as:

- interprocedural data-flow
- taint analysis
- exploit proof
- cross-file call-chain proof

For precise project-level call chains, use language-native tooling such as Go SSA, TypeScript compiler APIs, Java indexers, Semgrep taint mode, or CodeQL.
