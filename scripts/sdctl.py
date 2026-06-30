#!/usr/bin/env python3
"""SD project start controller."""

from __future__ import annotations

import argparse
import html
import importlib.util
import json
import math
import re
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path


RULE_FILES = [
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    ".github/copilot-instructions.md",
    ".cursorrules",
    ".windsurfrules",
    ".aider.conf.yml",
    ".continue/config.json",
    "README.md",
    "CONTRIBUTING.md",
]

PRIMARY_LEDGER_ORDER = [
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    ".github/copilot-instructions.md",
    ".cursorrules",
    ".windsurfrules",
]

MANAGED_START = "<!-- SD_RECOVERY_LEDGER_START -->"
MANAGED_END = "<!-- SD_RECOVERY_LEDGER_END -->"

MANIFESTS = [
    "package.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "package-lock.json",
    "pyproject.toml",
    "requirements.txt",
    "poetry.lock",
    "Pipfile",
    "Cargo.toml",
    "go.mod",
    "pom.xml",
    "build.gradle",
    "Gemfile",
    "composer.json",
]

SECURITY_TOOLS = [
    "codeql",
    "semgrep",
    "tree-sitter",
    "npm",
    "pnpm",
    "pip-audit",
    "cargo-audit",
    "govulncheck",
    "bandit",
    "ruff",
    "eslint",
]

SOURCE_EXTENSIONS = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".cs": "csharp",
    ".rb": "ruby",
    ".php": "php",
    ".swift": "swift",
    ".scala": "scala",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
}

IGNORED_SOURCE_PARTS = {
    ".git",
    ".next",
    ".turbo",
    ".venv",
    "venv",
    "__pycache__",
    "coverage",
    "dist",
    "build",
    "node_modules",
    "target",
}

TREE_SITTER_GRAMMAR_PACKAGES = {
    "python": ["tree_sitter_python", "tree_sitter_languages"],
    "javascript": ["tree_sitter_javascript", "tree_sitter_languages"],
    "typescript": ["tree_sitter_typescript", "tree_sitter_languages"],
    "go": ["tree_sitter_go", "tree_sitter_languages"],
    "rust": ["tree_sitter_rust", "tree_sitter_languages"],
    "java": ["tree_sitter_java", "tree_sitter_languages"],
    "c": ["tree_sitter_c", "tree_sitter_languages"],
    "cpp": ["tree_sitter_cpp", "tree_sitter_languages"],
    "csharp": ["tree_sitter_c_sharp", "tree_sitter_languages"],
    "kotlin": ["tree_sitter_kotlin", "tree_sitter_languages"],
    "ruby": ["tree_sitter_ruby", "tree_sitter_languages"],
    "php": ["tree_sitter_php", "tree_sitter_languages"],
    "shell": ["tree_sitter_bash", "tree_sitter_languages"],
    "swift": ["tree_sitter_swift", "tree_sitter_languages"],
    "scala": ["tree_sitter_scala", "tree_sitter_languages"],
}

TREE_SITTER_LANGUAGE_MODULES = {
    "python": ("tree_sitter_python", "language"),
    "javascript": ("tree_sitter_javascript", "language"),
    "go": ("tree_sitter_go", "language"),
    "rust": ("tree_sitter_rust", "language"),
    "java": ("tree_sitter_java", "language"),
    "c": ("tree_sitter_c", "language"),
    "cpp": ("tree_sitter_cpp", "language"),
    "csharp": ("tree_sitter_c_sharp", "language"),
    "kotlin": ("tree_sitter_kotlin", "language"),
    "ruby": ("tree_sitter_ruby", "language"),
    "php": ("tree_sitter_php", "language_php"),
    "shell": ("tree_sitter_bash", "language"),
    "swift": ("tree_sitter_swift", "language"),
    "scala": ("tree_sitter_scala", "language"),
}

DANGEROUS_CALLS = {
    "eval",
    "exec",
    "compile",
    "input",
    "open",
    "os.system",
    "os.popen",
    "subprocess.call",
    "subprocess.run",
    "subprocess.Popen",
    "pickle.load",
    "pickle.loads",
    "yaml.load",
    "shutil.rmtree",
    "exec.Command",
    "exec.CommandContext",
    "os.Create",
    "os.CreateTemp",
    "os.Open",
    "os.Remove",
    "os.RemoveAll",
    "os.Rename",
    "os.WriteFile",
}

HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}

DANGEROUS_BEHAVIOR_CATEGORIES = {
    "eval": "dynamic evaluation",
    "exec": "command execution",
    "compile": "dynamic evaluation",
    "input": "interactive input",
    "open": "file access",
    "os.system": "command execution",
    "os.popen": "command execution",
    "subprocess.call": "command execution",
    "subprocess.run": "command execution",
    "subprocess.Popen": "command execution",
    "pickle.load": "deserialization",
    "pickle.loads": "deserialization",
    "yaml.load": "deserialization",
    "shutil.rmtree": "destructive file operation",
    "exec.Command": "command execution",
    "exec.CommandContext": "command execution",
    "os.Create": "file write",
    "os.CreateTemp": "file write",
    "os.Open": "file access",
    "os.Remove": "destructive file operation",
    "os.RemoveAll": "destructive file operation",
    "os.Rename": "file move",
    "os.WriteFile": "file write",
}


def run(cmd: list[str], cwd: Path, check: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        check=check,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def git_root(path: Path) -> Path | None:
    proc = run(["git", "rev-parse", "--show-toplevel"], path)
    if proc.returncode == 0:
        return Path(proc.stdout.strip())
    return None


def ensure_git(path: Path) -> tuple[Path, bool]:
    root = git_root(path)
    if root is not None:
        return root, False
    run(["git", "init"], path, check=True)
    return git_root(path) or path.resolve(), True


def git_value(root: Path, args: list[str], default: str = "") -> str:
    proc = run(["git", *args], root)
    if proc.returncode == 0:
        return proc.stdout.strip()
    return default


def discover_rule_files(root: Path) -> list[Path]:
    found: list[Path] = []
    for rel in RULE_FILES:
        candidate = root / rel
        if candidate.exists():
            found.append(candidate)
    for candidate in (root / ".github" / "instructions").glob("*.instructions.md"):
        if candidate.exists():
            found.append(candidate)
    return found


def choose_ledger_file(root: Path, platform: str | None = None) -> Path:
    if platform:
        mapping = {
            "agents": "AGENTS.md",
            "claude": "CLAUDE.md",
            "gemini": "GEMINI.md",
            "copilot": ".github/copilot-instructions.md",
            "cursor": ".cursorrules",
            "windsurf": ".windsurfrules",
        }
        rel = mapping.get(platform, platform)
        return root / rel
    for rel in PRIMARY_LEDGER_ORDER:
        candidate = root / rel
        if candidate.exists():
            return candidate
    return root / ".sd" / "recovery-ledger.md"


def replace_managed_block(existing: str, block: str) -> str:
    if MANAGED_START in existing and MANAGED_END in existing:
        before = existing.split(MANAGED_START, 1)[0].rstrip()
        after = existing.split(MANAGED_END, 1)[1].lstrip()
        return f"{before}\n\n{block}\n\n{after}".rstrip() + "\n"
    prefix = existing.rstrip()
    if prefix:
        return f"{prefix}\n\n{block}\n"
    return f"{block}\n"


def ledger_block(root: Path, initialized: bool, note: str | None = None) -> str:
    branch = git_value(root, ["branch", "--show-current"], "unknown")
    head = git_value(root, ["rev-parse", "--short", "HEAD"], "no commits yet")
    status = git_value(root, ["status", "--short"], "")
    recent = git_value(root, ["log", "--oneline", "-5"], "")
    timestamp = datetime.now(timezone.utc).isoformat()
    lines = [
        MANAGED_START,
        "## SD Recovery Ledger",
        "",
        f"- Updated: `{timestamp}`",
        f"- Repository root: `{root}`",
        f"- Git initialized by SD: `{'yes' if initialized else 'no'}`",
        f"- Branch: `{branch or 'unknown'}`",
        f"- HEAD: `{head}`",
        f"- Working tree status: `{'clean' if not status else 'has changes'}`",
        "- Restore commands:",
        "  - `git status --short --branch`",
        "  - `git log --oneline -5`",
        "  - `git diff`",
        "- Safety rule: do not reset, checkout, clean, or revert unowned changes without explicit user approval.",
    ]
    if recent:
        lines.append("- Recent commits:")
        for line in recent.splitlines():
            lines.append(f"  - `{line}`")
    if note:
        lines.extend(["- Important change note:", f"  - {note}"])
    lines.append(MANAGED_END)
    return "\n".join(lines)


def write_ledger(root: Path, initialized: bool, platform: str | None, note: str | None) -> Path:
    ensure_sd_gitignore_rule(root)
    target = choose_ledger_file(root, platform)
    target.parent.mkdir(parents=True, exist_ok=True)
    existing = target.read_text(encoding="utf-8") if target.exists() else ""
    target.write_text(replace_managed_block(existing, ledger_block(root, initialized, note)), encoding="utf-8")
    return target


def ensure_sd_gitignore_rule(root: Path) -> None:
    gitignore = root / ".gitignore"
    existing = gitignore.read_text(encoding="utf-8") if gitignore.exists() else ""
    lines = existing.splitlines()
    if ".sd/" in lines or ".sd" in lines:
        return
    suffix = "\n" if existing and not existing.endswith("\n") else ""
    gitignore.write_text(f"{existing}{suffix}.sd/\n", encoding="utf-8")


def find_manifests(root: Path) -> list[str]:
    return [rel for rel in MANIFESTS if (root / rel).exists()]


def find_tools() -> dict[str, str | None]:
    return {tool: shutil.which(tool) for tool in SECURITY_TOOLS}


def module_available(name: str) -> bool:
    return importlib.util.find_spec(name) is not None


def source_inventory(root: Path) -> dict[str, object]:
    counts: dict[str, int] = {}
    examples: dict[str, list[str]] = {}
    total = 0
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if IGNORED_SOURCE_PARTS.intersection(path.relative_to(root).parts):
            continue
        language = SOURCE_EXTENSIONS.get(path.suffix.lower())
        if not language:
            continue
        total += 1
        counts[language] = counts.get(language, 0) + 1
        examples.setdefault(language, [])
        if len(examples[language]) < 5:
            examples[language].append(str(path.relative_to(root)))
    return {"total_source_files": total, "languages": counts, "examples": examples}


def tree_sitter_capability(root: Path) -> dict[str, object]:
    inventory = source_inventory(root)
    languages = sorted((inventory["languages"] or {}).keys())
    grammar_packages: dict[str, list[str]] = {}
    ready_languages: list[str] = []
    for language in languages:
        available = [pkg for pkg in TREE_SITTER_GRAMMAR_PACKAGES.get(language, []) if module_available(pkg)]
        grammar_packages[language] = available
        if available:
            ready_languages.append(language)

    cli = shutil.which("tree-sitter")
    runtime = module_available("tree_sitter")
    ast_ready = bool(cli or ready_languages)
    if ast_ready:
        confidence = "real-ast"
    elif runtime:
        confidence = "unknown"
    else:
        confidence = "heuristic"

    return {
        "runtime_python_package": runtime,
        "cli": cli,
        "source_inventory": inventory,
        "grammar_packages": grammar_packages,
        "ready_languages": ready_languages,
        "default_ast_confidence": confidence,
        "notes": (
            "tree-sitter is ready for parser-backed AST on listed languages"
            if ast_ready
            else "tree-sitter runtime or grammars are missing; do not claim AST-backed results"
        ),
    }


def node_text(node: object, source: bytes) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def child_by_type(node: object, node_type: str) -> object | None:
    for child in node.children:
        if child.type == node_type:
            return child
    return None


def walk_nodes(node: object):
    yield node
    for child in node.children:
        yield from walk_nodes(child)


def python_parser():
    if not (module_available("tree_sitter") and module_available("tree_sitter_python")):
        return None
    from tree_sitter import Language, Parser
    import tree_sitter_python

    parser = Parser()
    parser.language = Language(tree_sitter_python.language())
    return parser


def javascript_parser(language: str):
    if not module_available("tree_sitter"):
        return None
    from tree_sitter import Language, Parser

    parser = Parser()
    if language in {"javascript", "jsx"} and module_available("tree_sitter_javascript"):
        import tree_sitter_javascript

        parser.language = Language(tree_sitter_javascript.language())
        return parser
    if language == "typescript" and module_available("tree_sitter_typescript"):
        import tree_sitter_typescript

        parser.language = Language(tree_sitter_typescript.language_typescript())
        return parser
    if language == "tsx" and module_available("tree_sitter_typescript"):
        import tree_sitter_typescript

        parser.language = Language(tree_sitter_typescript.language_tsx())
        return parser
    return None


def generic_parser(language: str):
    if not module_available("tree_sitter"):
        return None
    module_info = TREE_SITTER_LANGUAGE_MODULES.get(language)
    if module_info is None:
        return None
    module_name, language_function = module_info
    if not module_available(module_name):
        return None
    from tree_sitter import Language, Parser

    module = __import__(module_name)
    parser = Parser()
    parser.language = Language(getattr(module, language_function)())
    return parser


def call_name(call_node: object, source: bytes) -> str:
    function = call_node.child_by_field_name("function")
    if function is None:
        return ""
    return node_text(function, source)


def enclosing_python_name(node: object, source: bytes) -> str | None:
    names: list[str] = []
    current = node.parent
    while current is not None:
        if current.type in {"function_definition", "class_definition"}:
            name_node = current.child_by_field_name("name") or child_by_type(current, "identifier")
            if name_node is not None:
                names.append(node_text(name_node, source))
        current = current.parent
    if not names:
        return None
    names.reverse()
    if len(names) >= 2 and names[-2][0].isupper():
        return f"{names[-2]}.{names[-1]}"
    return names[-1]


def enclosing_js_name(node: object, source: bytes) -> str | None:
    current = node.parent
    while current is not None:
        if current.type == "method_definition":
            name_node = child_by_type(current, "property_identifier") or child_by_type(current, "identifier")
            class_name = None
            parent = current.parent
            while parent is not None:
                if parent.type in {"class_declaration", "class"}:
                    class_node = child_by_type(parent, "type_identifier") or child_by_type(parent, "identifier")
                    if class_node is not None:
                        class_name = node_text(class_node, source)
                    break
                parent = parent.parent
            if name_node is not None:
                name = node_text(name_node, source)
                return f"{class_name}.{name}" if class_name else name
        if current.type in {"function_declaration", "function"}:
            name_node = child_by_type(current, "identifier")
            if name_node is not None:
                return node_text(name_node, source)
        if current.type == "arrow_function":
            parent = current.parent
            if parent is not None and parent.type == "variable_declarator":
                name_node = child_by_type(parent, "identifier")
                if name_node is not None:
                    return node_text(name_node, source)
        current = current.parent
    return None


def enclosing_go_name(node: object, source: bytes) -> str | None:
    current = node.parent
    while current is not None:
        if current.type in {"function_declaration", "method_declaration"}:
            name_node = current.child_by_field_name("name") or child_by_type(current, "field_identifier")
            if name_node is not None:
                return node_text(name_node, source)
        current = current.parent
    return None


def extract_python_file_symbols(path: Path, root: Path, parser: object) -> dict[str, object]:
    source = path.read_bytes()
    tree = parser.parse(source)
    root_node = tree.root_node
    classes: list[str] = []
    functions: list[str] = []
    imports: list[str] = []
    dangerous_calls: list[str] = []
    dangerous_call_sites: list[dict[str, str]] = []
    call_edges: list[dict[str, str]] = []

    for node in walk_nodes(root_node):
        if node.type == "class_definition":
            name_node = node.child_by_field_name("name") or child_by_type(node, "identifier")
            if name_node is not None:
                classes.append(node_text(name_node, source))
        elif node.type == "function_definition":
            name_node = node.child_by_field_name("name") or child_by_type(node, "identifier")
            if name_node is not None:
                name = node_text(name_node, source)
                parent = node.parent
                class_name = None
                while parent is not None:
                    if parent.type == "class_definition":
                        class_node = parent.child_by_field_name("name") or child_by_type(parent, "identifier")
                        if class_node is not None:
                            class_name = node_text(class_node, source)
                        break
                    parent = parent.parent
                functions.append(f"{class_name}.{name}" if class_name else name)
        elif node.type in {"import_statement", "import_from_statement"}:
            imports.append(" ".join(node_text(node, source).split()))
        elif node.type == "call":
            callee = call_name(node, source)
            caller = enclosing_python_name(node, source)
            if callee in DANGEROUS_CALLS:
                dangerous_calls.append(callee)
                dangerous_call_sites.append({"call": callee, "caller": caller or "unknown"})
            if caller and callee:
                call_edges.append({"caller": caller, "callee": callee})

    defined_short_names = {name.rsplit(".", 1)[-1] for name in functions}
    filtered_edges = [
        edge for edge in call_edges if edge["callee"].rsplit(".", 1)[-1] in defined_short_names
    ]
    return {
        "path": str(path.relative_to(root)),
        "language": "python",
        "confidence": "real-ast",
        "call_edge_confidence": "heuristic",
        "classes": sorted(dict.fromkeys(classes)),
        "functions": sorted(dict.fromkeys(functions)),
        "imports": sorted(dict.fromkeys(imports)),
        "dangerous_calls": sorted(dict.fromkeys(dangerous_calls)),
        "dangerous_call_sites": unique_call_sites(dangerous_call_sites),
        "call_edges": unique_edges(filtered_edges),
    }


def extract_js_file_symbols(path: Path, root: Path, parser: object, language: str) -> dict[str, object]:
    source = path.read_bytes()
    tree = parser.parse(source)
    root_node = tree.root_node
    classes: list[str] = []
    functions: list[str] = []
    imports: list[str] = []
    dangerous_calls: list[str] = []
    dangerous_call_sites: list[dict[str, str]] = []
    call_edges: list[dict[str, str]] = []

    for node in walk_nodes(root_node):
        if node.type in {"class_declaration", "class"}:
            name_node = child_by_type(node, "type_identifier") or child_by_type(node, "identifier")
            if name_node is not None:
                classes.append(node_text(name_node, source))
        elif node.type == "method_definition":
            name_node = child_by_type(node, "property_identifier") or child_by_type(node, "identifier")
            class_name = None
            parent = node.parent
            while parent is not None:
                if parent.type in {"class_declaration", "class"}:
                    class_node = child_by_type(parent, "type_identifier") or child_by_type(parent, "identifier")
                    if class_node is not None:
                        class_name = node_text(class_node, source)
                    break
                parent = parent.parent
            if name_node is not None:
                name = node_text(name_node, source)
                functions.append(f"{class_name}.{name}" if class_name else name)
        elif node.type in {"function_declaration", "function"}:
            name_node = child_by_type(node, "identifier")
            if name_node is not None:
                functions.append(node_text(name_node, source))
        elif node.type == "variable_declarator":
            name_node = child_by_type(node, "identifier")
            has_function_value = any(child.type in {"arrow_function", "function"} for child in node.children)
            if name_node is not None and has_function_value:
                functions.append(node_text(name_node, source))
        elif node.type == "import_statement":
            imports.append(" ".join(node_text(node, source).split()))
        elif node.type == "call_expression":
            callee = call_name(node, source)
            caller = enclosing_js_name(node, source)
            if callee in DANGEROUS_CALLS:
                dangerous_calls.append(callee)
                dangerous_call_sites.append({"call": callee, "caller": caller or "unknown"})
            if caller and callee:
                call_edges.append({"caller": caller, "callee": callee})

    defined_short_names = {name.rsplit(".", 1)[-1] for name in functions}
    filtered_edges = [
        edge for edge in call_edges if edge["callee"].rsplit(".", 1)[-1] in defined_short_names
    ]
    return {
        "path": str(path.relative_to(root)),
        "language": language,
        "confidence": "real-ast",
        "call_edge_confidence": "heuristic",
        "classes": sorted(dict.fromkeys(classes)),
        "functions": sorted(dict.fromkeys(functions)),
        "imports": sorted(dict.fromkeys(imports)),
        "dangerous_calls": sorted(dict.fromkeys(dangerous_calls)),
        "dangerous_call_sites": unique_call_sites(dangerous_call_sites),
        "call_edges": unique_edges(filtered_edges),
    }


def extract_generic_file_ast(path: Path, root: Path, parser: object, language: str) -> dict[str, object]:
    source = path.read_bytes()
    tree = parser.parse(source)
    root_node = tree.root_node
    node_types = Counter(node.type for node in walk_nodes(root_node))
    top_level_types = [child.type for child in root_node.children[:20]]
    dangerous_calls: list[str] = []
    dangerous_call_sites: list[dict[str, str]] = []
    if language == "go":
        for node in walk_nodes(root_node):
            if node.type != "call_expression":
                continue
            callee = call_name(node, source)
            if callee in DANGEROUS_CALLS:
                dangerous_calls.append(callee)
                dangerous_call_sites.append({"call": callee, "caller": enclosing_go_name(node, source) or "unknown"})
    return {
        "path": str(path.relative_to(root)),
        "language": language,
        "confidence": "real-ast",
        "call_edge_confidence": "unknown",
        "classes": [],
        "functions": [],
        "imports": [],
        "dangerous_calls": sorted(dict.fromkeys(dangerous_calls)),
        "dangerous_call_sites": unique_call_sites(dangerous_call_sites),
        "call_edges": [],
        "node_count": sum(node_types.values()),
        "named_node_count": sum(1 for node in walk_nodes(root_node) if node.is_named),
        "has_error": bool(root_node.has_error),
        "root_type": root_node.type,
        "top_level_types": top_level_types,
        "common_node_types": dict(node_types.most_common(12)),
    }


def unique_edges(edges: list[dict[str, str]]) -> list[dict[str, str]]:
    seen: set[tuple[str, str]] = set()
    unique: list[dict[str, str]] = []
    for edge in edges:
        key = (edge["caller"], edge["callee"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(edge)
    return unique


def unique_call_sites(sites: list[dict[str, str]]) -> list[dict[str, str]]:
    seen: set[tuple[str, str]] = set()
    unique: list[dict[str, str]] = []
    for site in sites:
        key = (site["call"], site["caller"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(site)
    return unique


def ast_symbol_inventory(root: Path) -> dict[str, object]:
    parser = python_parser()
    js_parser = javascript_parser("javascript")
    ts_parser = javascript_parser("typescript")
    tsx_parser = javascript_parser("tsx")
    files: list[dict[str, object]] = []
    unsupported_languages: list[str] = []
    inventory = source_inventory(root)

    if parser is not None:
        for path in sorted(root.rglob("*.py")):
            if IGNORED_SOURCE_PARTS.intersection(path.relative_to(root).parts):
                continue
            files.append(extract_python_file_symbols(path, root, parser))

    js_extensions = {
        ".js": (js_parser, "javascript"),
        ".jsx": (js_parser, "javascript"),
        ".mjs": (js_parser, "javascript"),
        ".cjs": (js_parser, "javascript"),
        ".ts": (ts_parser, "typescript"),
        ".tsx": (tsx_parser, "typescript"),
    }
    for path in sorted(root.rglob("*")):
        if not path.is_file() or IGNORED_SOURCE_PARTS.intersection(path.relative_to(root).parts):
            continue
        selected = js_extensions.get(path.suffix.lower())
        if not selected:
            continue
        selected_parser, language = selected
        if selected_parser is not None:
            files.append(extract_js_file_symbols(path, root, selected_parser, language))

    deep_symbol_paths = {item["path"] for item in files}
    for path in sorted(root.rglob("*")):
        if not path.is_file() or IGNORED_SOURCE_PARTS.intersection(path.relative_to(root).parts):
            continue
        if str(path.relative_to(root)) in deep_symbol_paths:
            continue
        language = SOURCE_EXTENSIONS.get(path.suffix.lower())
        if not language:
            continue
        selected_parser = generic_parser(language)
        if selected_parser is not None:
            files.append(extract_generic_file_ast(path, root, selected_parser, language))

    for language in sorted((inventory["languages"] or {}).keys()):
        if language == "python" and parser is None:
            unsupported_languages.append(language)
        elif language in {"javascript", "typescript"}:
            if (language == "javascript" and js_parser is None) or (
                language == "typescript" and ts_parser is None and tsx_parser is None
            ):
                unsupported_languages.append(language)
        elif generic_parser(language) is None:
            unsupported_languages.append(language)

    summary = {
        "files": len(files),
        "parsed_files": sum(1 for item in files if item.get("confidence") == "real-ast"),
        "classes": sum(len(item["classes"]) for item in files),
        "functions": sum(len(item["functions"]) for item in files),
        "imports": sum(len(item["imports"]) for item in files),
        "dangerous_calls": sum(len(item["dangerous_calls"]) for item in files),
        "call_edges": sum(len(item["call_edges"]) for item in files),
        "ast_nodes": sum(int(item.get("node_count", 0)) for item in files),
        "parse_errors": sum(1 for item in files if item.get("has_error")),
    }
    confidence = "real-ast" if files else "unknown"
    supported_languages = sorted(
        {
            str(item.get("language"))
            for item in files
            if item.get("confidence") == "real-ast" and item.get("language")
        }
    )
    return {
        "confidence": confidence,
        "supported_languages": supported_languages,
        "unsupported_languages": unsupported_languages,
        "summary": summary,
        "files": files,
        "notes": "All recognized languages with available tree-sitter grammars are parsed as real AST. Python/JavaScript/TypeScript include deeper symbol extraction; other languages include generic AST structure until language-specific extractors are added.",
    }


def slug(value: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_.:/@-]+", "_", value).strip("_")
    return cleaned or "node"


def add_graph_node(nodes: dict[str, dict[str, object]], node_id: str, label: str, kind: str, **attrs: object) -> str:
    existing = nodes.setdefault(node_id, {"id": node_id, "label": label, "kind": kind})
    existing.update({key: value for key, value in attrs.items() if value not in (None, "")})
    return node_id


def add_graph_edge(edges: list[dict[str, object]], source: str, target: str, relation: str, **attrs: object) -> None:
    if source == target:
        return
    edges.append({"source": source, "target": target, "relation": relation, **attrs})


def graph_from_ast_inventory(root: Path, inventory: dict[str, object]) -> dict[str, object]:
    nodes: dict[str, dict[str, object]] = {}
    edges: list[dict[str, object]] = []
    project_id = add_graph_node(nodes, "project:root", root.name or str(root), "project", group="project")

    for item in inventory.get("files", []):
        rel_path = str(item.get("path", ""))
        if not rel_path:
            continue
        language = str(item.get("language", "unknown"))
        file_id = add_graph_node(
            nodes,
            f"file:{rel_path}",
            rel_path,
            "file",
            file=rel_path,
            language=language,
            group=language,
        )
        add_graph_edge(edges, project_id, file_id, "contains_file")

        for class_name in item.get("classes", []):
            class_id = add_graph_node(
                nodes,
                f"symbol:{rel_path}:class:{class_name}",
                str(class_name),
                "symbol",
                file=rel_path,
                symbol_kind="class",
                group="class",
            )
            add_graph_edge(edges, file_id, class_id, "contains_symbol")

        for function_name in item.get("functions", []):
            symbol_kind = "route_handler" if str(function_name) in {"GET", "POST", "PATCH", "DELETE", "PUT", "HEAD", "OPTIONS"} and rel_path.endswith("/route.ts") else "function"
            function_id = add_graph_node(
                nodes,
                f"symbol:{rel_path}:function:{function_name}",
                str(function_name),
                "symbol",
                file=rel_path,
                symbol_kind=symbol_kind,
                group="route" if symbol_kind == "route_handler" else "function",
            )
            add_graph_edge(edges, file_id, function_id, "contains_symbol")
            if symbol_kind == "route_handler":
                route_path = "/api/" + rel_path.removeprefix("src/app/api/").removesuffix("/route.ts")
                route_id = add_graph_node(
                    nodes,
                    f"route:{rel_path}:{function_name}",
                    f"{function_name} {route_path}",
                    "route",
                    file=rel_path,
                    method=str(function_name),
                    group="route",
                )
                add_graph_edge(edges, file_id, route_id, "exposes_route")
                add_graph_edge(edges, route_id, function_id, "implemented_by")

        for import_text in item.get("imports", []):
            import_label = str(import_text)
            import_id = add_graph_node(
                nodes,
                f"import:{slug(import_label)}",
                import_label[:140],
                "import",
                group="import",
            )
            add_graph_edge(edges, file_id, import_id, "imports")

        for call in item.get("dangerous_calls", []):
            call_id = add_graph_node(
                nodes,
                f"dangerous:{slug(str(call))}",
                str(call),
                "dangerous_call",
                group="dangerous",
            )
            add_graph_edge(edges, file_id, call_id, "uses_dangerous_call", confidence="real-ast")

        for entrypoint in route_entrypoints_from_source(root, item):
            if entrypoint.get("kind") not in {"http-route", "websocket", "rpc"}:
                continue
            label = str(entrypoint.get("label", "entrypoint"))
            route_id = add_graph_node(
                nodes,
                f"entrypoint:{slug(str(entrypoint.get('id', label)))}",
                label,
                "route" if entrypoint.get("kind") == "http-route" else str(entrypoint.get("kind")),
                file=rel_path,
                method=entrypoint.get("method"),
                route=entrypoint.get("route"),
                protocol=entrypoint.get("protocol"),
                framework_hint=entrypoint.get("framework_hint"),
                group="route",
            )
            add_graph_edge(edges, file_id, route_id, "exposes_route", confidence=entrypoint.get("confidence"))
            symbol = str(entrypoint.get("symbol", ""))
            if symbol:
                handler_id = add_graph_node(
                    nodes,
                    f"symbol:{rel_path}:route_handler:{symbol}",
                    symbol,
                    "symbol",
                    file=rel_path,
                    symbol_kind="route_handler",
                    group="route",
                )
                add_graph_edge(edges, file_id, handler_id, "contains_symbol")
                add_graph_edge(edges, route_id, handler_id, "implemented_by", confidence=entrypoint.get("confidence"))

        file_functions = {str(name): f"symbol:{rel_path}:function:{name}" for name in item.get("functions", [])}
        for edge in item.get("call_edges", []):
            caller = str(edge.get("caller", ""))
            callee = str(edge.get("callee", ""))
            source_id = file_functions.get(caller) or f"call:{rel_path}:{slug(caller)}"
            target_id = file_functions.get(callee) or f"call:{slug(callee)}"
            if source_id not in nodes:
                add_graph_node(nodes, source_id, caller, "call_target", file=rel_path, group="call")
            if target_id not in nodes:
                add_graph_node(nodes, target_id, callee, "call_target", group="call")
            add_graph_edge(edges, source_id, target_id, "calls", confidence=item.get("call_edge_confidence", "heuristic"))

    edge_counts = Counter((edge["source"], edge["target"], edge["relation"]) for edge in edges)
    deduped_edges: dict[tuple[object, object, object], dict[str, object]] = {}
    for edge in edges:
        key = (edge["source"], edge["target"], edge["relation"])
        deduped_edges.setdefault(key, {**edge, "weight": edge_counts[key]})
    edges = list(deduped_edges.values())

    adjacency: dict[str, set[str]] = defaultdict(set)
    for edge in edges:
        adjacency[str(edge["source"])].add(str(edge["target"]))
        adjacency[str(edge["target"])].add(str(edge["source"]))
    for node_id, node in nodes.items():
        node["degree"] = len(adjacency[node_id])

    position_graph_nodes(nodes, edges)
    return {
        "metadata": {
            "generator": "sdctl scan",
            "root": str(root),
            "confidence": inventory.get("confidence", "unknown"),
            "nodes": len(nodes),
            "edges": len(edges),
        },
        "nodes": list(nodes.values()),
        "edges": edges,
    }


def position_graph_nodes(nodes: dict[str, dict[str, object]], edges: list[dict[str, object]]) -> None:
    groups: dict[str, list[str]] = defaultdict(list)
    for node_id, node in nodes.items():
        groups[str(node.get("group") or node.get("kind") or "other")].append(node_id)

    width = 1800
    height = 1200
    center_x = width / 2
    center_y = height / 2
    radius = 390
    ordered_groups = sorted(groups, key=lambda group: (-len(groups[group]), group))
    if "project" in groups:
        nodes["project:root"]["x"] = center_x
        nodes["project:root"]["y"] = center_y

    for index, group in enumerate(ordered_groups):
        members = sorted(groups[group], key=lambda node_id: (-int(nodes[node_id].get("degree", 0)), str(nodes[node_id].get("label", node_id))))
        angle = 2 * math.pi * index / max(1, len(ordered_groups))
        group_x = center_x + radius * math.cos(angle)
        group_y = center_y + radius * math.sin(angle)
        local_radius = 40 + 10 * math.sqrt(len(members))
        for member_index, node_id in enumerate(members):
            if node_id == "project:root":
                continue
            local_angle = 2 * math.pi * member_index / max(1, len(members))
            spread = local_radius * (0.45 + (member_index % 5) / 5)
            nodes[node_id]["x"] = round(group_x + spread * math.cos(local_angle), 2)
            nodes[node_id]["y"] = round(group_y + spread * math.sin(local_angle), 2)


def write_graph_html(graph: dict[str, object], output_path: Path) -> None:
    node_list = graph.get("nodes", [])
    edge_list = graph.get("edges", [])
    kind_counts = Counter(str(node.get("kind", "unknown")) for node in node_list if isinstance(node, dict))
    relation_counts = Counter(str(edge.get("relation", "unknown")) for edge in edge_list if isinstance(edge, dict))
    route_count = sum(1 for node in node_list if isinstance(node, dict) and node.get("kind") in {"route", "websocket", "rpc"})
    risk_count = sum(1 for node in node_list if isinstance(node, dict) and node.get("kind") == "dangerous_call")
    palette = {
        "project": "#111827",
        "file": "#2563eb",
        "symbol": "#059669",
        "route": "#ea580c",
        "import": "#6b7280",
        "dangerous_call": "#dc2626",
        "call_target": "#a16207",
    }
    filters = "\n".join(
        f'<label><input type="checkbox" class="kind" value="{html.escape(kind)}" checked> {html.escape(kind)} <span>{count}</span></label>'
        for kind, count in sorted(kind_counts.items())
    )
    relation_filters = "\n".join(
        f'<label><input type="checkbox" class="relationFilter" value="{html.escape(relation)}" checked> {html.escape(relation)} <span>{count}</span></label>'
        for relation, count in sorted(relation_counts.items())
    )
    payload_nodes = json.dumps(node_list, ensure_ascii=False)
    payload_edges = json.dumps(edge_list, ensure_ascii=False)
    payload_palette = json.dumps(palette, ensure_ascii=False)
    output_path.write_text(
        f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SD Tree-sitter Graph</title>
<style>
body {{ margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #f6f8fb; color: #0f172a; overflow: hidden; }}
.app {{ display: grid; grid-template-columns: 360px 1fr; height: 100vh; }}
aside {{ background: #fff; border-right: 1px solid #dbe3ef; padding: 16px; overflow: auto; }}
h1 {{ font-size: 18px; margin: 0 0 6px; }}
.muted {{ color: #64748b; font-size: 12px; line-height: 1.45; }}
.stats {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin: 14px 0; }}
.stats div {{ border: 1px solid #e2e8f0; border-radius: 8px; padding: 8px; background: #f8fafc; }}
.stats b {{ display: block; font-size: 18px; }}
input[type="search"] {{ width: 100%; padding: 9px 10px; border: 1px solid #cbd5e1; border-radius: 8px; margin: 10px 0; }}
.modebar {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 6px; margin: 12px 0; }}
.modebar button {{ border: 1px solid #cbd5e1; background: #fff; border-radius: 8px; padding: 8px 6px; font-size: 12px; color: #334155; cursor: pointer; }}
.modebar button.active {{ background: #0f172a; color: #fff; border-color: #0f172a; }}
.section {{ margin-top: 14px; padding-top: 12px; border-top: 1px solid #e2e8f0; }}
.section h2 {{ font-size: 12px; text-transform: uppercase; letter-spacing: .08em; color: #475569; margin: 0 0 8px; }}
.filters label {{ display: flex; justify-content: space-between; gap: 8px; font-size: 13px; padding: 5px 0; }}
.filters span {{ color: #64748b; }}
#details {{ margin-top: 14px; padding: 10px; border: 1px solid #e2e8f0; border-radius: 8px; background: #f8fafc; font-size: 13px; line-height: 1.45; }}
main {{ overflow: hidden; }}
svg {{ width: 100%; height: 100%; background: linear-gradient(180deg, #fbfdff 0%, #eef3f8 100%); cursor: grab; }}
svg:active {{ cursor: grabbing; }}
.edge {{ stroke: #94a3b8; stroke-opacity: .38; }}
.edge.calls {{ stroke: #16a34a; }}
.edge.imports {{ stroke: #2563eb; }}
.edge.exposes_route, .edge.implemented_by {{ stroke: #ea580c; }}
.edge.uses_dangerous_call {{ stroke: #dc2626; stroke-opacity: .7; }}
.node circle {{ stroke: white; stroke-width: 1.5px; }}
.node text {{ font-size: 10px; fill: #0f172a; paint-order: stroke; stroke: rgba(255,255,255,.9); stroke-width: 3px; pointer-events: none; }}
.node.selected circle {{ stroke: #0f172a; stroke-width: 4px; }}
.dim {{ opacity: .1; }}
.spotlight {{ opacity: 1; }}
.hidden {{ display: none; }}
code {{ word-break: break-all; }}
</style>
</head>
<body>
<div class="app">
<aside>
<h1>SD Tree-sitter Graph</h1>
<div class="muted">Parser-backed project structure graph. Call edges are structural hints, not interprocedural proof.</div>
<div class="stats"><div><b>{len(node_list)}</b><span class="muted">nodes</span></div><div><b>{len(edge_list)}</b><span class="muted">edges</span></div><div><b>{route_count}</b><span class="muted">routes</span></div><div><b>{risk_count}</b><span class="muted">risks</span></div></div>
<div class="modebar"><button type="button" class="mode active" data-mode="all">All View</button><button type="button" class="mode" data-mode="path">Path View</button><button type="button" class="mode" data-mode="risk">Risk View</button></div>
<input id="search" type="search" placeholder="Search files, symbols, imports">
<div class="section"><h2>Node filters</h2><div class="filters">{filters}</div></div>
<div class="section"><h2>Relation filters</h2><div class="filters">{relation_filters}</div></div>
<div id="details"><span class="muted">Click a node to inspect it.</span></div>
</aside>
<main><svg id="graph" viewBox="0 0 1800 1200"></svg></main>
</div>
<script>
const nodes = {payload_nodes};
const edges = {payload_edges};
const palette = {payload_palette};
const svg = document.getElementById('graph');
const details = document.getElementById('details');
const nodeById = new Map(nodes.map(n => [n.id, n]));
let mode = 'all';
let selectedId = null;
const g = document.createElementNS('http://www.w3.org/2000/svg', 'g');
const edgeLayer = document.createElementNS('http://www.w3.org/2000/svg', 'g');
const nodeLayer = document.createElementNS('http://www.w3.org/2000/svg', 'g');
g.append(edgeLayer, nodeLayer);
svg.appendChild(g);
function color(n) {{ return palette[n.kind] || '#475569'; }}
function radius(n) {{ return Math.max(4, Math.min(18, 4 + Math.sqrt(n.degree || 0) * 2.2)); }}
function esc(s) {{ return String(s ?? '').replace(/[&<>"']/g, ch => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[ch])); }}
for (const e of edges) {{
  const s = nodeById.get(e.source), t = nodeById.get(e.target);
  if (!s || !t) continue;
  const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
  line.setAttribute('x1', s.x || 0); line.setAttribute('y1', s.y || 0); line.setAttribute('x2', t.x || 0); line.setAttribute('y2', t.y || 0);
  line.setAttribute('stroke-width', Math.max(1, Math.min(5, e.weight || 1)));
  line.dataset.source = e.source; line.dataset.target = e.target; line.dataset.relation = e.relation;
  line.classList.add('edge', e.relation);
  edgeLayer.appendChild(line);
}}
for (const n of nodes) {{
  const el = document.createElementNS('http://www.w3.org/2000/svg', 'g');
  el.classList.add('node'); el.dataset.id = n.id; el.dataset.kind = n.kind; el.dataset.label = String(n.label || '').toLowerCase();
  el.setAttribute('transform', `translate(${{n.x || 0}},${{n.y || 0}})`);
  const circle = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
  circle.setAttribute('r', radius(n)); circle.setAttribute('fill', color(n));
  const title = document.createElementNS('http://www.w3.org/2000/svg', 'title');
  title.textContent = `${{n.label}}\\n${{n.kind}}\\ndegree=${{n.degree || 0}}`;
  const text = document.createElementNS('http://www.w3.org/2000/svg', 'text');
  text.setAttribute('x', radius(n) + 4); text.setAttribute('y', 3);
  text.textContent = (n.degree || 0) >= 4 || n.kind === 'project' || n.kind === 'route' ? n.label : '';
  el.append(circle, title, text);
  el.addEventListener('mousedown', ev => ev.stopPropagation());
  el.addEventListener('click', ev => {{ ev.preventDefault(); ev.stopPropagation(); selectNode(n.id); }});
  nodeLayer.appendChild(el);
}}
function selectNode(id) {{
  selectedId = id;
  const n = nodeById.get(id);
  const neighbors = edges.filter(e => e.source === id || e.target === id).slice(0, 24);
  details.innerHTML = `<b>${{esc(n.label)}}</b><br><code>${{esc(n.id)}}</code><br><span class="muted">kind=${{esc(n.kind)}} · degree=${{n.degree || 0}}${{n.file ? ' · ' + esc(n.file) : ''}}${{n.route ? ' · ' + esc(n.route) : ''}}</span><hr style="border:0;border-top:1px solid #e2e8f0;margin:8px 0">` + neighbors.map(e => `${{esc(e.relation)}}: <code>${{esc(e.source === id ? e.target : e.source)}}</code>`).join('<br>');
  for (const el of document.querySelectorAll('.node')) {{
    el.classList.toggle('selected', el.dataset.id === id);
    el.classList.toggle('dim', el.dataset.id !== id && !neighbors.some(e => e.source === el.dataset.id || e.target === el.dataset.id));
  }}
  for (const el of document.querySelectorAll('.edge')) el.classList.toggle('dim', el.dataset.source !== id && el.dataset.target !== id);
}}
function applyFilters() {{
  const q = document.getElementById('search').value.trim().toLowerCase();
  const enabled = new Set([...document.querySelectorAll('.kind:checked')].map(i => i.value));
  const enabledRelations = new Set([...document.querySelectorAll('.relationFilter:checked')].map(i => i.value));
  const visible = new Set();
  const relationVisible = new Set();
  for (const edgeEl of document.querySelectorAll('.edge')) {{
    const source = nodeById.get(edgeEl.dataset.source);
    const target = nodeById.get(edgeEl.dataset.target);
    const pathMode = mode !== 'path' || ['exposes_route', 'implemented_by', 'uses_dangerous_call'].includes(edgeEl.dataset.relation);
    const riskMode = mode !== 'risk' || edgeEl.dataset.relation === 'uses_dangerous_call' || source?.kind === 'dangerous_call' || target?.kind === 'dangerous_call';
    if (enabledRelations.has(edgeEl.dataset.relation) && pathMode && riskMode) {{
      relationVisible.add(edgeEl.dataset.source);
      relationVisible.add(edgeEl.dataset.target);
    }}
  }}
  for (const el of document.querySelectorAll('.node')) {{
    const n = nodeById.get(el.dataset.id);
    const modeOk = mode === 'all' || relationVisible.has(el.dataset.id) || (mode === 'path' && ['project', 'file', 'route'].includes(n?.kind)) || (mode === 'risk' && n?.kind === 'dangerous_call');
    const ok = modeOk && enabled.has(el.dataset.kind) && (!q || el.dataset.label.includes(q) || el.dataset.id.toLowerCase().includes(q) || String(n?.file || '').toLowerCase().includes(q));
    el.classList.toggle('hidden', !ok);
    if (ok) visible.add(el.dataset.id);
  }}
  for (const el of document.querySelectorAll('.edge')) el.classList.toggle('hidden', !visible.has(el.dataset.source) || !visible.has(el.dataset.target) || !enabledRelations.has(el.dataset.relation));
  if (selectedId && visible.has(selectedId)) selectNode(selectedId);
}}
document.getElementById('search').addEventListener('input', applyFilters);
document.querySelectorAll('.kind').forEach(i => i.addEventListener('change', applyFilters));
document.querySelectorAll('.relationFilter').forEach(i => i.addEventListener('change', applyFilters));
document.querySelectorAll('.mode').forEach(button => button.addEventListener('click', ev => {{
  ev.preventDefault();
  mode = button.dataset.mode;
  document.querySelectorAll('.mode').forEach(item => item.classList.toggle('active', item === button));
  applyFilters();
}}));
let view = {{x:0,y:0,w:1800,h:1200}}, dragging = false, last = null;
function setView() {{ svg.setAttribute('viewBox', `${{view.x}} ${{view.y}} ${{view.w}} ${{view.h}}`); }}
svg.addEventListener('wheel', ev => {{ ev.preventDefault(); const scale = ev.deltaY > 0 ? 1.1 : 0.9; const mx = view.x + ev.offsetX / svg.clientWidth * view.w; const my = view.y + ev.offsetY / svg.clientHeight * view.h; view.x = mx - (mx - view.x) * scale; view.y = my - (my - view.y) * scale; view.w *= scale; view.h *= scale; setView(); }}, {{passive:false}});
svg.addEventListener('mousedown', ev => {{ dragging = true; last = [ev.clientX, ev.clientY]; }});
window.addEventListener('mouseup', () => dragging = false);
window.addEventListener('mousemove', ev => {{ if (!dragging) return; view.x += (last[0]-ev.clientX)/svg.clientWidth*view.w; view.y += (last[1]-ev.clientY)/svg.clientHeight*view.h; last = [ev.clientX, ev.clientY]; setView(); }});
</script>
</body>
</html>
""",
        encoding="utf-8",
    )


def write_graph_report(graph: dict[str, object], output_path: Path) -> None:
    nodes = graph.get("nodes", [])
    edges = graph.get("edges", [])
    kind_counts = Counter(str(node.get("kind", "unknown")) for node in nodes if isinstance(node, dict))
    relation_counts = Counter(str(edge.get("relation", "unknown")) for edge in edges if isinstance(edge, dict))
    most_connected = sorted(
        [node for node in nodes if isinstance(node, dict)],
        key=lambda node: (-int(node.get("degree", 0)), str(node.get("label", ""))),
    )[:20]
    lines = [
        "# SD Tree-sitter Graph Report",
        "",
        f"- Nodes: `{len(nodes)}`",
        f"- Edges: `{len(edges)}`",
        f"- Confidence: `{graph.get('metadata', {}).get('confidence', 'unknown')}`",
        "- Note: `calls` edges are same-file structural hints, not proven interprocedural call chains.",
        "",
        "## Node Kinds",
    ]
    for kind, count in kind_counts.most_common():
        lines.append(f"- `{kind}`: {count}")
    lines.extend(["", "## Edge Relations"])
    for relation, count in relation_counts.most_common():
        lines.append(f"- `{relation}`: {count}")
    lines.extend(["", "## Most Connected Nodes"])
    for node in most_connected:
        location = f" `{node.get('file')}`" if node.get("file") else ""
        lines.append(f"- `{node.get('label')}` ({node.get('kind')}, degree {node.get('degree', 0)}){location}")
    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_graph_artifacts(
    root: Path,
    inventory: dict[str, object],
) -> tuple[dict[str, object], dict[str, str | None]]:
    ensure_sd_gitignore_rule(root)
    out_dir = root / ".sd"
    out_dir.mkdir(parents=True, exist_ok=True)
    graph = graph_from_ast_inventory(root, inventory)

    ast_path = out_dir / "ast-symbols.json"
    graph_path = out_dir / "tree-sitter-graph.json"
    report_path = out_dir / "TREE_SITTER_GRAPH_REPORT.md"
    ast_path.write_text(json.dumps(inventory, indent=2, ensure_ascii=False), encoding="utf-8")
    graph_path.write_text(json.dumps(graph, indent=2, ensure_ascii=False), encoding="utf-8")
    write_graph_report(graph, report_path)
    html_path = out_dir / "tree-sitter-graph.html"
    write_graph_html(graph, html_path)
    artifacts = {
        "out_dir": str(out_dir),
        "ast_symbols": str(ast_path),
        "graph_json": str(graph_path),
        "graph_html": str(html_path) if html_path else None,
        "report": str(report_path),
    }
    return graph, artifacts


def read_ast_artifact(root: Path) -> dict[str, object] | None:
    path = root / ".sd" / "ast-symbols.json"
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


def load_package_json(root: Path) -> dict[str, object]:
    package_path = root / "package.json"
    if not package_path.exists():
        return {}
    try:
        package = json.loads(package_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {}
    return package if isinstance(package, dict) else {}


def next_route_path(rel_path: str) -> str | None:
    if not re.search(r"/route\.(ts|tsx|js|jsx|mjs|cjs)$", rel_path):
        return None
    if not rel_path.startswith("src/app/api/"):
        return None
    route = re.sub(r"/route\.(ts|tsx|js|jsx|mjs|cjs)$", "", rel_path.removeprefix("src/app/api/"))
    route = re.sub(r"/?\([^/]+\)", "", route)
    route = route.replace("[", ":").replace("]", "")
    return "/api" if not route else f"/api/{route.strip('/')}"


def http_route_entrypoint(
    *,
    language: str,
    method: str,
    route: str,
    rel_path: str,
    framework_hint: str,
    confidence: object,
    evidence: str,
    symbol: str | None = None,
    label_method: str | None = None,
) -> dict[str, object]:
    display_method = label_method or method
    entrypoint = {
        "id": f"http-route:{language}:{method}:{route}:{rel_path}:{symbol or ''}",
        "label": f"{display_method} {route}",
        "kind": "http-route",
        "protocol": "http",
        "path": rel_path,
        "language": language,
        "method": method,
        "route": route,
        "framework_hint": framework_hint,
        "confidence": confidence,
        "evidence": evidence,
        "test_surface": "http",
    }
    if symbol:
        entrypoint["symbol"] = symbol
    return entrypoint


def parse_go_serve_mux_pattern(pattern: str) -> tuple[str, str, str]:
    parts = pattern.strip().split(None, 1)
    if len(parts) == 2 and parts[0].upper() in HTTP_METHODS and parts[1].startswith("/"):
        method = parts[0].upper()
        return method, parts[1], method
    return "ANY", pattern.strip(), "GET"


def go_handler_symbol(expression: str) -> str:
    identifiers = re.findall(r"[A-Za-z_][\w]*(?:\.[A-Za-z_][\w]*)?", expression)
    return identifiers[-1] if identifiers else ""


def read_source_text(root: Path, rel_path: str) -> str:
    try:
        return (root / rel_path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def route_entrypoints_from_source(root: Path, item: dict[str, object]) -> list[dict[str, object]]:
    rel_path = str(item.get("path", ""))
    language = str(item.get("language", "unknown"))
    text = read_source_text(root, rel_path)
    confidence = item.get("confidence", "unknown")
    routes: list[dict[str, object]] = []

    if language == "python":
        for receiver, method, route in re.findall(r"@([\w.]+)\.(get|post|put|patch|delete|head|options)\(\s*['\"]([^'\"]+)['\"]", text):
            routes.append(
                {
                    "id": f"http-route:python:{method.upper()}:{route}:{rel_path}",
                    "label": f"{method.upper()} {route}",
                    "kind": "http-route",
                    "protocol": "http",
                    "path": rel_path,
                    "language": language,
                    "method": method.upper(),
                    "route": route,
                    "framework_hint": receiver,
                    "confidence": confidence,
                    "evidence": "ast-parsed Python file matched route decorator pattern",
                    "test_surface": "http",
                }
            )
        for receiver, route in re.findall(r"@([\w.]+)\.websocket\(\s*['\"]([^'\"]+)['\"]", text):
            routes.append(
                {
                    "id": f"websocket:python:{route}:{rel_path}",
                    "label": f"WS {route}",
                    "kind": "websocket",
                    "protocol": "ws",
                    "path": rel_path,
                    "language": language,
                    "route": route,
                    "framework_hint": receiver,
                    "confidence": confidence,
                    "evidence": "ast-parsed Python file matched websocket decorator pattern",
                    "test_surface": "websocket",
                }
            )
        if re.search(r"\b(?:ET|etree|ElementTree|xml\.etree\.ElementTree)\.(?:fromstring|parse)\s*\(", text):
            routes.append(xml_parser_entrypoint(rel_path, language, confidence))

    if language == "java":
        method_map = {
            "GetMapping": "GET",
            "PostMapping": "POST",
            "PutMapping": "PUT",
            "PatchMapping": "PATCH",
            "DeleteMapping": "DELETE",
            "RequestMapping": "ANY",
        }
        for annotation, route in re.findall(r"@(\w+Mapping)\(\s*(?:value\s*=\s*)?['\"]([^'\"]+)['\"]", text):
            method = method_map.get(annotation, "ANY")
            routes.append(
                {
                    "id": f"http-route:java:{method}:{route}:{rel_path}",
                    "label": f"{method} {route}",
                    "kind": "http-route",
                    "protocol": "http",
                    "path": rel_path,
                    "language": language,
                    "method": method,
                    "route": route,
                    "framework_hint": "spring",
                    "confidence": confidence,
                    "evidence": "ast-parsed Java file matched Spring mapping annotation",
                    "test_surface": "http",
                }
            )
        for route in re.findall(r"@ServerEndpoint\(\s*['\"]([^'\"]+)['\"]", text):
            routes.append(
                {
                    "id": f"websocket:java:{route}:{rel_path}",
                    "label": f"WS {route}",
                    "kind": "websocket",
                    "protocol": "ws",
                    "path": rel_path,
                    "language": language,
                    "route": route,
                    "framework_hint": "jakarta.websocket",
                    "confidence": confidence,
                    "evidence": "ast-parsed Java file matched ServerEndpoint annotation",
                    "test_surface": "websocket",
                }
            )
        if re.search(r"\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|JAXBContext)\.newInstance\s*\(", text):
            routes.append(xml_parser_entrypoint(rel_path, language, confidence))

    if language == "go":
        for receiver, pattern, handler in re.findall(
            r"\b((?:http)|(?:[A-Za-z_][\w]*(?:\.[A-Za-z_][\w]*)?))\.(?:HandleFunc|Handle)\(\s*['\"]([^'\"]+)['\"]\s*,\s*([^,\n]+)?",
            text,
        ):
            method, route, label_method = parse_go_serve_mux_pattern(pattern)
            framework = "net/http" if receiver == "http" else "net/http ServeMux"
            symbol = go_handler_symbol(handler or "")
            routes.append(
                http_route_entrypoint(
                    language=language,
                    method=method,
                    route=route,
                    rel_path=rel_path,
                    framework_hint=framework,
                    confidence=confidence,
                    evidence="ast-parsed Go file matched net/http HandleFunc or ServeMux pattern",
                    symbol=symbol or None,
                    label_method=label_method,
                )
            )
        for service in re.findall(r"\bRegister([A-Za-z0-9_]+)Server\s*\(", text):
            routes.append(
                {
                    "id": f"rpc:go:grpc:{service}:{rel_path}",
                    "label": f"RPC grpc {service}",
                    "kind": "rpc",
                    "protocol": "rpc",
                    "path": rel_path,
                    "language": language,
                    "service": service,
                    "framework_hint": "grpc",
                    "confidence": confidence,
                    "evidence": "ast-parsed Go file matched gRPC Register*Server pattern",
                    "test_surface": "rpc",
                }
            )

    if language == "ruby":
        for method, route in re.findall(r"(?m)^\s*(get|post|put|patch|delete|head|options)\s+['\"]([^'\"]+)['\"]", text):
            routes.append(
                {
                    "id": f"http-route:ruby:{method.upper()}:{route}:{rel_path}",
                    "label": f"ruby rack route {route}",
                    "kind": "http-route",
                    "protocol": "http",
                    "path": rel_path,
                    "language": language,
                    "method": method.upper(),
                    "route": route,
                    "framework_hint": "rack/sinatra",
                    "confidence": confidence,
                    "evidence": "ast-parsed Ruby file matched Rack/Sinatra route pattern",
                    "test_surface": "http",
                }
            )

    if language in {"javascript", "typescript"}:
        for route in re.findall(r"\bapp\.ws\(\s*['\"]([^'\"]+)['\"]", text):
            routes.append(
                {
                    "id": f"websocket:{language}:app-ws:{route}:{rel_path}",
                    "label": f"WS {route}",
                    "kind": "websocket",
                    "protocol": "ws",
                    "path": rel_path,
                    "language": language,
                    "route": route,
                    "framework_hint": "express-ws",
                    "confidence": confidence,
                    "evidence": "ast-parsed JavaScript/TypeScript file matched app.ws route pattern",
                    "test_surface": "websocket",
                }
            )
        for route in re.findall(r"\bWebSocketServer\s*\(\s*\{[^}]*\bpath\s*:\s*['\"]([^'\"]+)['\"]", text):
            routes.append(
                {
                    "id": f"websocket:{language}:wss:{route}:{rel_path}",
                    "label": f"WS {route}",
                    "kind": "websocket",
                    "protocol": "ws",
                    "path": rel_path,
                    "language": language,
                    "route": route,
                    "framework_hint": "ws",
                    "confidence": confidence,
                    "evidence": "ast-parsed JavaScript/TypeScript file matched WebSocketServer path pattern",
                    "test_surface": "websocket",
                }
            )
        if re.search(r"\b(?:parseString|parseStringPromise|parseFromString)\s*\(", text):
            routes.append(xml_parser_entrypoint(rel_path, language, confidence))

    return routes


def xml_parser_entrypoint(rel_path: str, language: str, confidence: object) -> dict[str, object]:
    return {
        "id": f"xml-parser:{language}:{rel_path}",
        "label": f"XML parser {rel_path}",
        "kind": "xml-parser",
        "protocol": "xml",
        "path": rel_path,
        "language": language,
        "confidence": confidence,
        "evidence": "ast-parsed file matched XML parser entrypoint pattern",
        "test_surface": "xml",
    }


def proto_rpc_entrypoints(root: Path) -> list[dict[str, object]]:
    entrypoints: list[dict[str, object]] = []
    for path in sorted(root.rglob("*.proto")):
        if IGNORED_SOURCE_PARTS.intersection(path.relative_to(root).parts):
            continue
        rel_path = str(path.relative_to(root))
        text = read_source_text(root, rel_path)
        for service, body in re.findall(r"\bservice\s+(\w+)\s*\{([\s\S]*?)\}", text):
            for rpc in re.findall(r"\brpc\s+(\w+)\s*\(", body):
                entrypoints.append(
                    {
                        "id": f"rpc:proto:{service}.{rpc}:{rel_path}",
                        "label": f"RPC proto {service}.{rpc}",
                        "kind": "rpc",
                        "protocol": "rpc",
                        "path": rel_path,
                        "language": "proto",
                        "service": service,
                        "method": rpc,
                        "confidence": "heuristic",
                        "evidence": "proto file declared an RPC service method",
                        "test_surface": "rpc",
                    }
                )
    return entrypoints


def unique_entrypoints(entrypoints: list[dict[str, object]]) -> list[dict[str, object]]:
    seen: set[str] = set()
    unique: list[dict[str, object]] = []
    for entrypoint in entrypoints:
        entrypoint_id = str(entrypoint.get("id", ""))
        if not entrypoint_id or entrypoint_id in seen:
            continue
        seen.add(entrypoint_id)
        unique.append(entrypoint)
    return unique


def security_entrypoint_inventory(root: Path, ast_symbols: dict[str, object]) -> dict[str, object]:
    entrypoints: list[dict[str, object]] = []
    package = load_package_json(root)

    bin_entry = package.get("bin")
    if isinstance(bin_entry, str):
        entrypoints.append(
            {
                "id": "package-bin:package",
                "label": "package bin package",
                "kind": "package-bin",
                "protocol": "cli",
                "path": bin_entry,
                "command": bin_entry,
                "confidence": "heuristic",
                "test_surface": "cli",
            }
        )
    elif isinstance(bin_entry, dict):
        for name, command in sorted(bin_entry.items()):
            if isinstance(command, str):
                entrypoints.append(
                    {
                        "id": f"package-bin:{name}",
                        "label": f"package bin {name}",
                        "kind": "package-bin",
                        "protocol": "cli",
                        "path": command,
                        "command": command,
                        "confidence": "heuristic",
                        "test_surface": "cli",
                    }
                )

    for item in ast_symbols.get("files", []):
        if not isinstance(item, dict):
            continue
        rel_path = str(item.get("path", ""))
        functions = [str(name) for name in item.get("functions", []) if isinstance(name, str)]
        entrypoints.extend(route_entrypoints_from_source(root, item))
        route_path = next_route_path(rel_path)
        if route_path:
            for function in functions:
                method = function.rsplit(".", 1)[-1]
                if method not in HTTP_METHODS:
                    continue
                entrypoints.append(
                    {
                        "id": f"http-route:{method}:{route_path}",
                        "label": f"{method} {route_path}",
                        "kind": "http-route",
                        "protocol": "http",
                        "path": rel_path,
                        "symbol": function,
                        "method": method,
                        "route": route_path,
                        "confidence": "real-ast",
                        "test_surface": "http",
                    }
                )
    entrypoints.extend(proto_rpc_entrypoints(root))

    entrypoints = unique_entrypoints(entrypoints)
    by_kind = Counter(str(entry["kind"]) for entry in entrypoints)
    return {
        "summary": {"total": len(entrypoints), "by_kind": dict(sorted(by_kind.items()))},
        "entrypoints": entrypoints,
        "notes": "Security entrypoints are external input surfaces such as HTTP, WebSocket, RPC, XML parsers, and CLI bins. Main functions and package scripts are startup/setup clues, not security entrypoints.",
    }


def dangerous_behavior_inventory(ast_symbols: dict[str, object]) -> dict[str, object]:
    behaviors: list[dict[str, object]] = []
    for item in ast_symbols.get("files", []):
        if not isinstance(item, dict):
            continue
        rel_path = str(item.get("path", ""))
        language = str(item.get("language", "unknown"))
        sites = item.get("dangerous_call_sites")
        if not isinstance(sites, list) or not sites:
            sites = [{"call": call, "caller": "unknown"} for call in item.get("dangerous_calls", [])]
        for site in sites:
            if not isinstance(site, dict):
                continue
            call = str(site.get("call", ""))
            if not call:
                continue
            caller = str(site.get("caller", "unknown"))
            category = DANGEROUS_BEHAVIOR_CATEGORIES.get(call, "dangerous API")
            behaviors.append(
                {
                    "id": f"dangerous:{rel_path}:{caller}:{call}",
                    "path": rel_path,
                    "language": language,
                    "caller": caller,
                    "call": call,
                    "category": category,
                    "confidence": item.get("confidence", "unknown"),
                    "evidence": f"{call} inside {caller} in {rel_path}",
                }
            )
    by_category = Counter(str(behavior["category"]) for behavior in behaviors)
    return {
        "summary": {"total": len(behaviors), "by_category": dict(sorted(by_category.items()))},
        "behaviors": behaviors,
        "notes": "Dangerous behavior evidence is AST-backed when the source file has real-ast confidence. It is a probe target, not proof of exploitability.",
    }


def runtime_probe(entrypoint: dict[str, object], behavior: dict[str, object]) -> dict[str, object]:
    kind = entrypoint.get("kind")
    if kind == "http-route":
        method = str(entrypoint.get("method", "GET"))
        route = str(entrypoint.get("route", "/"))
        return {
            "surface": "http",
            "method": method,
            "path": route,
            "suggested_request": f"curl -i -X {method} http://localhost:<port>{route} --data '<controlled-test-input>'",
            "setup_notes": [
                "start the application with the detected dev/start command before invoking this probe",
                "use harmless controlled input and confirm side effects in an isolated test environment",
            ],
            "observe": [
                "server logs around the dangerous behavior",
                "response status/body",
                "filesystem, process, or network side effects depending on the behavior category",
            ],
        }
    if kind == "websocket":
        route = str(entrypoint.get("route", "/"))
        return {
            "surface": "websocket",
            "path": route,
            "suggested_request": f"connect ws://localhost:<port>{route} and send '<controlled-test-input>'",
            "setup_notes": [
                "start the application with the smallest command exposing this websocket endpoint",
                "use harmless controlled messages and capture server logs plus connection close behavior",
            ],
            "observe": ["connection lifecycle", "server logs", "messages", "side effects related to the behavior category"],
        }
    if kind == "rpc":
        service = str(entrypoint.get("service", "<service>"))
        method = str(entrypoint.get("method", "<method>"))
        return {
            "surface": "rpc",
            "service": service,
            "method": method,
            "suggested_request": f"invoke {service}.{method} with a harmless controlled request using the project RPC client or grpcurl",
            "setup_notes": [
                "start the RPC server in an isolated environment",
                "derive the request schema from proto, generated client code, or service definitions",
            ],
            "observe": ["RPC status", "server logs", "response message", "side effects related to the behavior category"],
        }
    if kind == "xml-parser":
        return {
            "surface": "xml",
            "path": str(entrypoint.get("path", "")),
            "suggested_request": "feed a minimal benign XML document through the owning HTTP/RPC/CLI surface or direct parser harness",
            "setup_notes": [
                "identify the runtime path that supplies XML to this parser before testing parser hardening",
                "use harmless XML first; only test parser features in an isolated environment",
            ],
            "observe": ["parser errors", "logs", "response behavior", "filesystem or network side effects"],
        }
    if kind == "package-bin":
        command = str(entrypoint.get("command") or entrypoint.get("path") or "<entrypoint>")
        return {
            "surface": "process",
            "command": command,
            "suggested_request": f"{command} '<controlled-test-input>'",
            "setup_notes": [
                "install project dependencies in an isolated environment before invoking this probe",
                "use harmless controlled input and capture stdout, stderr, exit code, and side effects",
            ],
            "observe": ["stdout", "stderr", "exit code", "side effects related to the behavior category"],
        }
    return {
        "surface": "runtime-command",
        "command": str(entrypoint.get("command", "<command>")),
        "setup_notes": ["confirm the command starts a reachable runtime surface before probing"],
        "observe": ["runtime logs", "exit code", "side effects related to the behavior category"],
    }


def security_probe_plan(
    entrypoint_inventory: dict[str, object], behavior_inventory: dict[str, object]
) -> dict[str, object]:
    probes: list[dict[str, object]] = []
    entrypoints = [
        entry
        for entry in entrypoint_inventory.get("entrypoints", [])
        if isinstance(entry, dict)
    ]
    behaviors = [
        behavior
        for behavior in behavior_inventory.get("behaviors", [])
        if isinstance(behavior, dict)
    ]
    for entrypoint in entrypoints:
        entry_path = str(entrypoint.get("path", ""))
        entry_symbol = str(entrypoint.get("symbol", ""))
        for behavior in behaviors:
            if str(behavior.get("path", "")) != entry_path:
                continue
            caller = str(behavior.get("caller", "unknown"))
            if entry_symbol and caller not in {entry_symbol, entry_symbol.rsplit(".", 1)[-1], "unknown"}:
                continue
            confidence = "real-ast" if caller not in {"", "unknown"} else "heuristic"
            probes.append(
                {
                    "id": f"probe:{entrypoint.get('id')}:{behavior.get('id')}",
                    "entrypoint": entrypoint,
                    "dangerous_behavior": behavior,
                    "relationship": "same-file",
                    "confidence": confidence,
                    "runtime_test": runtime_probe(entrypoint, behavior),
                    "safety": "Run only in an isolated test environment with non-destructive controlled inputs.",
                }
            )
    return {
        "summary": {
            "candidate_probes": len(probes),
            "basis": "entrypoints plus AST dangerous behavior evidence",
        },
        "probes": probes,
        "handoff": {
            "purpose": "Structured targets for a later AI agent to stand up the real runtime and validate reachability safely.",
            "recommended_order": [
                "install dependencies",
                "start the smallest runtime exposing the entrypoint",
                "invoke each probe with controlled input",
                "record observed reachability and side effects",
            ],
        },
    }


def write_security_entrypoint_artifact(
    root: Path,
    entrypoint_inventory: dict[str, object],
    behavior_inventory: dict[str, object],
    probe_plan: dict[str, object],
) -> Path:
    ensure_sd_gitignore_rule(root)
    out_dir = root / ".sd"
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "security-entrypoints.json"
    payload = {
        "schema": "sd.security-entrypoints.v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "entrypoint_inventory": entrypoint_inventory,
        "dangerous_behavior_inventory": behavior_inventory,
        "security_probe_plan": probe_plan,
    }
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def write_security_markdown_report(
    root: Path,
    entrypoint_inventory: dict[str, object],
    behavior_inventory: dict[str, object],
    probe_plan: dict[str, object],
    available_tools: dict[str, str],
    missing_tools: list[str],
) -> Path:
    ensure_sd_gitignore_rule(root)
    out_dir = root / ".sd"
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "SECURITY_SCAN_REPORT.md"
    entrypoints = [entry for entry in entrypoint_inventory.get("entrypoints", []) if isinstance(entry, dict)]
    behaviors = [behavior for behavior in behavior_inventory.get("behaviors", []) if isinstance(behavior, dict)]
    probes = [probe for probe in probe_plan.get("probes", []) if isinstance(probe, dict)]
    lines = [
        "# SD Security Scan Report",
        "",
        f"- Generated: `{datetime.now(timezone.utc).isoformat()}`",
        f"- Project: `{root}`",
        f"- Entrypoints: `{len(entrypoints)}`",
        f"- Dangerous behaviors: `{len(behaviors)}`",
        f"- Runtime probe candidates: `{len(probes)}`",
        "- Confidence note: static evidence is labeled; runtime probes are handoff targets, not exploit proof.",
        "",
        "## Entrypoints",
    ]
    if entrypoints:
        for entry in entrypoints:
            details = [
                f"kind `{entry.get('kind', 'unknown')}`",
                f"confidence `{entry.get('confidence', 'unknown')}`",
            ]
            if entry.get("framework_hint"):
                details.append(f"framework `{entry.get('framework_hint')}`")
            if entry.get("symbol"):
                details.append(f"handler `{entry.get('symbol')}`")
            lines.append(f"- `{entry.get('label')}` in `{entry.get('path')}` ({', '.join(details)})")
    else:
        lines.append("- None detected. Check whether this stack needs a language-specific route extractor.")

    lines.extend(["", "## Dangerous Behaviors"])
    if behaviors:
        for behavior in behaviors:
            lines.append(
                f"- `{behavior.get('call')}` in `{behavior.get('path')}` caller `{behavior.get('caller')}` "
                f"category `{behavior.get('category')}` confidence `{behavior.get('confidence')}`"
            )
    else:
        lines.append("- None detected by the current AST-backed dangerous-call inventory.")

    lines.extend(["", "## Runtime Probe Plan"])
    if probes:
        for probe in probes:
            entry = probe.get("entrypoint", {})
            behavior = probe.get("dangerous_behavior", {})
            runtime = probe.get("runtime_test", {})
            lines.append(
                f"- `{entry.get('label')}` -> `{behavior.get('call')}` "
                f"({probe.get('relationship')}, confidence `{probe.get('confidence')}`)"
            )
            if runtime.get("suggested_request"):
                lines.append(f"  - Suggested request: `{runtime.get('suggested_request')}`")
    else:
        lines.append("- No probe candidates. This can mean no dangerous behavior was found, or entrypoints and behaviors were not connected.")

    lines.extend(["", "## Analyzer Availability"])
    if available_tools:
        for name, tool_path in sorted(available_tools.items()):
            lines.append(f"- Available `{name}`: `{tool_path}`")
    else:
        lines.append("- No external security analyzers were found on PATH.")
    if missing_tools:
        lines.append(f"- Missing: `{', '.join(missing_tools)}`")

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def detect_test_commands(root: Path) -> list[str]:
    commands: list[str] = []
    if (root / "package.json").exists():
        try:
            package = json.loads((root / "package.json").read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            package = {}
        scripts = package.get("scripts", {}) if isinstance(package, dict) else {}
        if isinstance(scripts, dict):
            if "test" in scripts:
                commands.append("npm test")
            if "lint" in scripts:
                commands.append("npm run lint")
            if "build" in scripts:
                commands.append("npm run build")
    if (root / "pnpm-lock.yaml").exists():
        if "npm test" in commands:
            commands.append("pnpm test")
        if "npm run lint" in commands:
            commands.append("pnpm lint")
        if "npm run build" in commands:
            commands.append("pnpm build")
    if (root / "pyproject.toml").exists() or (root / "requirements.txt").exists():
        commands.extend(["pytest", "ruff check ."])
    if (root / "Cargo.toml").exists():
        commands.extend(["cargo test", "cargo clippy"])
    if (root / "go.mod").exists():
        commands.extend(["go test ./...", "govulncheck ./..."])
    return sorted(dict.fromkeys(commands))


def role_report(goal: str) -> dict[str, object]:
    return {
        "chief_planner": {
            "goal": goal,
            "required_flow": "chief planner -> executor -> dialectical supervisor -> chief planner synthesis",
        },
        "executor": {"status": "collected evidence"},
        "dialectical_supervisor": {
            "checks": [
                "project instructions read",
                "git state known",
                "claims labeled by evidence confidence",
                "security-sensitive surfaces escalated",
            ]
        },
    }


def cmd_init(args: argparse.Namespace) -> dict[str, object]:
    target = Path(args.path).resolve()
    root, initialized = ensure_git(target)
    rules = discover_rule_files(root)
    ledger = write_ledger(root, initialized, args.platform, args.note)
    return {
        **role_report("initialize project context and recovery"),
        "root": str(root),
        "git_initialized": initialized,
        "ledger_file": str(ledger),
        "rule_files": [str(path) for path in rules],
        "manifests": find_manifests(root),
        "test_commands": detect_test_commands(root),
        "synthesis": "Git is initialized and an SD recovery ledger is available for future agents.",
    }


def base_scan(root: Path, goal: str) -> dict[str, object]:
    rules = discover_rule_files(root)
    tools = find_tools()
    available_tools = {name: path for name, path in tools.items() if path}
    missing_tools = [name for name, path in tools.items() if not path]
    return {
        **role_report(goal),
        "root": str(root),
        "git_root": str(git_root(root)) if git_root(root) else None,
        "rule_files": [str(path) for path in rules],
        "manifests": find_manifests(root),
        "test_commands": detect_test_commands(root),
        "tree_sitter": tree_sitter_capability(root),
        "ast_symbols": ast_symbol_inventory(root),
        "available_security_tools": available_tools,
        "missing_security_tools": missing_tools,
    }


def cmd_scan(args: argparse.Namespace) -> dict[str, object]:
    root = Path(args.path).resolve()
    report = base_scan(root, "full project scan")
    report["scan_scope"] = [
        "project instruction reconciliation",
        "git state",
        "language manifests",
        "test command discovery",
        "tree-sitter source inventory and AST readiness",
        "security analyzer availability",
        "AST/call-chain capability labeling",
    ]
    report["confidence_policy"] = ["real-ast", "real-call-chain", "rule-match", "heuristic", "unknown"]
    graph, artifacts = write_graph_artifacts(root, report["ast_symbols"])
    report["graph"] = graph.get("metadata", {})
    report["ast_artifact"] = artifacts["ast_symbols"]
    report["graph_artifacts"] = {key: value for key, value in artifacts.items() if key != "out_dir"}
    report["synthesis"] = "Full scan inventory and Tree-sitter graph artifacts complete. Treat call edges as structural hints unless a real call-chain tool validates them."
    return report


def cmd_sec(args: argparse.Namespace) -> dict[str, object]:
    root = Path(args.path).resolve()
    report = base_scan(root, "security-focused scan")
    cached_ast = read_ast_artifact(root)
    if cached_ast is not None:
        report["ast_symbols"] = cached_ast
        report["ast_source"] = "artifact"
    else:
        report["ast_source"] = "fresh-parse"
        ensure_sd_gitignore_rule(root)
        out_dir = root / ".sd"
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "ast-symbols.json").write_text(
            json.dumps(report["ast_symbols"], indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    report["ast_artifact"] = str(root / ".sd" / "ast-symbols.json")
    entrypoints = security_entrypoint_inventory(root, report["ast_symbols"])
    dangerous_behaviors = dangerous_behavior_inventory(report["ast_symbols"])
    probe_plan = security_probe_plan(entrypoints, dangerous_behaviors)
    security_artifact = write_security_entrypoint_artifact(root, entrypoints, dangerous_behaviors, probe_plan)
    security_report = write_security_markdown_report(
        root,
        entrypoints,
        dangerous_behaviors,
        probe_plan,
        report["available_security_tools"],
        report["missing_security_tools"],
    )
    report["entrypoint_inventory"] = entrypoints
    report["dangerous_behavior_inventory"] = dangerous_behaviors
    report["security_probe_plan"] = probe_plan
    report["security_entrypoint_artifact"] = str(security_artifact)
    report["security_report_artifact"] = str(security_report)
    report["security_surfaces"] = [
        "command execution",
        "file writes and path traversal",
        "network and SSRF",
        "auth and authorization",
        "secrets",
        "injection",
        "deserialization",
        "template rendering",
    ]
    report["synthesis"] = "Security scan inventory complete: entrypoints, AST dangerous behaviors, and runtime probe handoff are available. Do not treat missing analyzers as clean results."
    return report


def cmd_review(args: argparse.Namespace) -> dict[str, object]:
    root = Path(args.path).resolve()
    report = base_scan(root, "dialectical project review")
    report["review_roles"] = [
        "chief planner: define acceptance and risks",
        "executor: present evidence",
        "dialectical supervisor: find contradictions and unsafe claims",
        "chief planner synthesis: decide pass, fix, stop, or ask authorization",
    ]
    report["synthesis"] = "Review frame prepared; attach a patch, plan, or implementation evidence for concrete judgment."
    return report


def cmd_all(args: argparse.Namespace) -> dict[str, object]:
    root = Path(args.path).resolve()
    init_report = cmd_init(argparse.Namespace(path=str(root), platform=args.platform, note=args.note))
    scan_report = cmd_scan(argparse.Namespace(path=str(root)))
    sec_report = cmd_sec(argparse.Namespace(path=str(root)))
    review_report = cmd_review(argparse.Namespace(path=str(root)))
    return {
        **role_report("full SD flow"),
        "root": str(root),
        "steps": {
            "init": init_report,
            "scan": scan_report,
            "sec": sec_report,
            "review": review_report,
        },
        "synthesis": "Full SD flow complete: init, scan, sec, and review ran in order.",
    }


def emit(report: dict[str, object], as_json: bool) -> None:
    if as_json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return
    for key, value in report.items():
        print(f"{key}: {value}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="SD project start controller")
    parser.add_argument("--json", action="store_true", help="emit JSON")
    sub = parser.add_subparsers(dest="command", required=True)

    all_cmd = sub.add_parser("all", help="run init, scan, sec, and review")
    all_cmd.add_argument("path", nargs="?", default=".")
    all_cmd.add_argument("--platform", help="ledger target: agents, claude, gemini, copilot, cursor, windsurf, or path")
    all_cmd.add_argument("--note", help="important change note to record in the recovery ledger")
    all_cmd.set_defaults(func=cmd_all)

    init = sub.add_parser("init", help="initialize Git and write SD recovery ledger")
    init.add_argument("path", nargs="?", default=".")
    init.add_argument("--platform", help="ledger target: agents, claude, gemini, copilot, cursor, windsurf, or path")
    init.add_argument("--note", help="important change note to record in the recovery ledger")
    init.set_defaults(func=cmd_init)

    scan = sub.add_parser("scan", help="full project scan")
    scan.add_argument("path", nargs="?", default=".")
    scan.set_defaults(func=cmd_scan)

    sec = sub.add_parser("sec", help="security-focused scan")
    sec.add_argument("path", nargs="?", default=".")
    sec.set_defaults(func=cmd_sec)

    review = sub.add_parser("review", help="prepare dialectical review")
    review.add_argument("path", nargs="?", default=".")
    review.set_defaults(func=cmd_review)

    return parser


def normalize_argv(argv: list[str] | None) -> list[str] | None:
    if argv is None:
        raw = sys.argv[1:]
    else:
        raw = list(argv)
    commands = {"all", "init", "scan", "sec", "review"}
    first_positional_index = None
    for index, token in enumerate(raw):
        if token == "--json":
            continue
        if token.startswith("-"):
            continue
        first_positional_index = index
        break
    if first_positional_index is None:
        return [*raw, "all", "."]
    if raw[first_positional_index] in commands:
        return raw
    return [*raw[:first_positional_index], "all", *raw[first_positional_index:]]


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(normalize_argv(argv))
    try:
        report = args.func(args)
    except subprocess.CalledProcessError as exc:
        print(exc.stderr or str(exc), file=sys.stderr)
        return exc.returncode or 1
    emit(report, args.json)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
