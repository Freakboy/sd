#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SKILL_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/sd"
VENV="$CACHE_DIR/venv"
PYTHON_BIN="${PYTHON:-python3}"

mkdir -p "$CACHE_DIR"

if [ ! -x "$VENV/bin/python" ]; then
  "$PYTHON_BIN" -m venv "$VENV"
  "$VENV/bin/python" -m pip install --upgrade pip >&2
fi

"$VENV/bin/python" - <<'PY' || "$VENV/bin/python" -m pip install -r "$SKILL_DIR/scripts/requirements-tree-sitter.txt" >&2
import importlib.util
missing = [
    name
    for name in (
        "tree_sitter",
        "tree_sitter_python",
        "tree_sitter_javascript",
        "tree_sitter_typescript",
        "tree_sitter_go",
        "tree_sitter_rust",
        "tree_sitter_java",
        "tree_sitter_c",
        "tree_sitter_cpp",
        "tree_sitter_c_sharp",
        "tree_sitter_kotlin",
        "tree_sitter_bash",
        "tree_sitter_php",
        "tree_sitter_ruby",
        "tree_sitter_swift",
        "tree_sitter_scala",
    )
    if importlib.util.find_spec(name) is None
]
raise SystemExit(1 if missing else 0)
PY

exec "$VENV/bin/python" "$SKILL_DIR/scripts/sdctl.py" "$@"
