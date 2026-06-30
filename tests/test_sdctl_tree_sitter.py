import importlib.util
import json
import subprocess
from pathlib import Path


MODULE_PATH = Path(__file__).resolve().parents[1] / "scripts" / "sdctl.py"
SPEC = importlib.util.spec_from_file_location("sdctl", MODULE_PATH)
sdctl = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(sdctl)


def test_scan_extracts_python_symbols_with_tree_sitter(tmp_path, capsys):
    sample = tmp_path / "app.py"
    sample.write_text(
        "\n".join(
            [
                "import os",
                "from pathlib import Path",
                "",
                "class Runner:",
                "    def go(self):",
                "        return helper('echo ok')",
                "",
                "def helper(cmd):",
                "    return os.system(cmd)",
            ]
        ),
        encoding="utf-8",
    )

    rc = sdctl.main(["--json", "scan", str(tmp_path)])

    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    ast_symbols = report["ast_symbols"]
    assert ast_symbols["confidence"] == "real-ast"
    assert ast_symbols["summary"]["functions"] == 2
    assert ast_symbols["summary"]["classes"] == 1
    assert ast_symbols["summary"]["imports"] == 2
    assert ast_symbols["summary"]["dangerous_calls"] == 1
    assert ast_symbols["files"][0]["functions"] == ["Runner.go", "helper"]
    assert ast_symbols["files"][0]["classes"] == ["Runner"]
    assert "os.system" in ast_symbols["files"][0]["dangerous_calls"]
    assert {"caller": "Runner.go", "callee": "helper"} in ast_symbols["files"][0]["call_edges"]


def test_detect_test_commands_only_reports_existing_package_scripts(tmp_path):
    (tmp_path / "package.json").write_text(
        json.dumps({"scripts": {"test": "vitest run", "build": "next build"}}),
        encoding="utf-8",
    )

    assert sdctl.detect_test_commands(tmp_path) == ["npm run build", "npm test"]


def test_source_inventory_ignores_generated_next_directory(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "page.tsx").write_text("export default function Page() { return null }", encoding="utf-8")
    (tmp_path / ".next" / "server").mkdir(parents=True)
    (tmp_path / ".next" / "server" / "bundle.js").write_text("generated()", encoding="utf-8")

    inventory = sdctl.source_inventory(tmp_path)

    assert inventory["languages"] == {"typescript": 1}
    assert inventory["total_source_files"] == 1


def test_scan_extracts_typescript_symbols_with_tree_sitter(tmp_path, capsys):
    sample = tmp_path / "app.tsx"
    sample.write_text(
        "\n".join(
            [
                "import { exec } from 'child_process';",
                "class Runner { go() { return helper('x') } }",
                "export function helper(cmd: string) { return eval(cmd) }",
                "const arrow = () => helper('y');",
            ]
        ),
        encoding="utf-8",
    )

    rc = sdctl.main(["--json", "scan", str(tmp_path)])

    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    ast_symbols = report["ast_symbols"]
    assert ast_symbols["confidence"] == "real-ast"
    assert ast_symbols["summary"]["functions"] == 3
    assert ast_symbols["summary"]["classes"] == 1
    assert ast_symbols["summary"]["imports"] == 1
    assert ast_symbols["summary"]["dangerous_calls"] == 1
    file_symbols = ast_symbols["files"][0]
    assert file_symbols["functions"] == ["Runner.go", "arrow", "helper"]
    assert file_symbols["classes"] == ["Runner"]
    assert "eval" in file_symbols["dangerous_calls"]
    assert {"caller": "Runner.go", "callee": "helper"} in file_symbols["call_edges"]


def test_scan_parses_many_tree_sitter_languages(tmp_path, capsys):
    samples = {
        "main.go": "package main\nfunc main() {}\n",
        "lib.rs": "pub fn hello() -> &'static str { \"ok\" }\n",
        "App.java": "class App { void run() {} }\n",
        "main.c": "int main(void) { return 0; }\n",
        "main.cpp": "int main() { return 0; }\n",
        "script.sh": "echo ok\n",
        "index.php": "<?php function hello() { return 'ok'; }\n",
        "thing.rb": "def hello\n  'ok'\nend\n",
        "Program.cs": "class Program { static void Main() {} }\n",
        "App.swift": "func hello() -> String { \"ok\" }\n",
        "Main.kt": "fun main() { println(\"ok\") }\n",
        "Thing.scala": "object Thing { def hello = \"ok\" }\n",
    }
    for rel_path, content in samples.items():
        (tmp_path / rel_path).write_text(content, encoding="utf-8")

    rc = sdctl.main(["--json", "scan", str(tmp_path)])

    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    ast_symbols = report["ast_symbols"]
    parsed_languages = {item["language"] for item in ast_symbols["files"]}
    for language in {"go", "rust", "java", "c", "cpp", "shell", "php", "ruby", "csharp", "swift", "kotlin", "scala"}:
        assert language in parsed_languages
    generic_items = [
        item
        for item in ast_symbols["files"]
        if item["language"] in {"go", "rust", "java", "c", "cpp", "shell", "php", "ruby", "csharp", "swift", "kotlin", "scala"}
    ]
    assert all(item["confidence"] == "real-ast" for item in generic_items)
    assert all(item["node_count"] > 0 for item in generic_items)
    assert ast_symbols["summary"]["parsed_files"] >= len(samples)
    assert not set(parsed_languages).intersection(ast_symbols["unsupported_languages"])


def test_graph_command_is_not_exposed():
    help_text = sdctl.build_parser().format_help()

    assert "graph" not in help_text


def test_scan_generates_tree_sitter_artifacts(tmp_path, capsys):
    src = tmp_path / "src" / "app" / "api" / "jobs"
    src.mkdir(parents=True)
    sample = src / "route.ts"
    sample.write_text(
        "\n".join(
            [
                "import { NextResponse } from 'next/server';",
                "export async function GET() { return NextResponse.json({ ok: true }) }",
                "export async function POST() { return GET() }",
            ]
        ),
        encoding="utf-8",
    )

    rc = sdctl.main(["--json", "scan", str(tmp_path)])

    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    out_dir = tmp_path / ".sd"
    assert report["ast_symbols"]["confidence"] == "real-ast"
    assert report["graph"]["nodes"] >= 6
    assert report["graph"]["edges"] >= 6
    assert report["graph_artifacts"]["graph_json"] == str(out_dir / "tree-sitter-graph.json")
    assert (out_dir / "ast-symbols.json").exists()
    assert (out_dir / "tree-sitter-graph.json").exists()
    assert (out_dir / "tree-sitter-graph.html").exists()
    assert (out_dir / "TREE_SITTER_GRAPH_REPORT.md").exists()
    assert ".sd/" in (tmp_path / ".gitignore").read_text(encoding="utf-8").splitlines()

    graph = json.loads((out_dir / "tree-sitter-graph.json").read_text(encoding="utf-8"))
    route_labels = {node["label"] for node in graph["nodes"] if node["kind"] == "route"}
    assert "GET /api/jobs" in route_labels
    assert "POST /api/jobs" in route_labels
    graph_html = (out_dir / "tree-sitter-graph.html").read_text(encoding="utf-8")
    assert "Path View" in graph_html
    assert "Risk View" in graph_html
    assert "relationFilter" in graph_html
    assert 'type="button"' in graph_html
    assert "stopPropagation" in graph_html
    assert "location.reload" not in graph_html
    assert "setInterval" not in graph_html


def test_scan_parser_has_no_graph_or_out_flags():
    parser = sdctl.build_parser()
    scan_parser = parser._subparsers._group_actions[0].choices["scan"]
    help_text = scan_parser.format_help()

    assert "--graph" not in help_text
    assert "--out" not in help_text
    assert "--no-html" not in help_text


def test_init_without_rule_file_does_not_create_agents_md(tmp_path, capsys):
    rc = sdctl.main(["--json", "init", str(tmp_path), "--note", "no rule file test"])

    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert not (tmp_path / "AGENTS.md").exists()
    assert report["ledger_file"] == str(tmp_path / ".sd" / "recovery-ledger.md")
    assert (tmp_path / ".sd" / "recovery-ledger.md").exists()
    assert ".sd/" in (tmp_path / ".gitignore").read_text(encoding="utf-8").splitlines()


def test_sd_gitignore_rule_is_not_duplicated(tmp_path, capsys):
    (tmp_path / ".gitignore").write_text("node_modules/\n.sd/\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("def hello():\n    return 'ok'\n", encoding="utf-8")

    assert sdctl.main(["--json", "scan", str(tmp_path)]) == 0
    capsys.readouterr()
    assert sdctl.main(["--json", "scan", str(tmp_path)]) == 0

    lines = (tmp_path / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert lines.count(".sd/") == 1


def test_sd_gitignore_rule_only_ignores_sd_data_folder(tmp_path, capsys):
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "fixture.json").write_text('{"ok": true}\n', encoding="utf-8")

    assert sdctl.main(["--json", "init", str(tmp_path)]) == 0
    capsys.readouterr()

    lines = (tmp_path / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert ".sd/" in lines
    assert "data/" not in lines
    assert "data" not in lines


def test_sec_reuses_scan_ast_artifacts(tmp_path, capsys):
    src = tmp_path / "src" / "app" / "api" / "jobs"
    src.mkdir(parents=True)
    (src / "route.ts").write_text(
        "\n".join(
            [
                "export async function GET() { return Response.json({ ok: true }) }",
                "export async function POST() { return GET() }",
            ]
        ),
        encoding="utf-8",
    )

    assert sdctl.main(["--json", "scan", str(tmp_path)]) == 0
    capsys.readouterr()
    rc = sdctl.main(["--json", "sec", str(tmp_path)])

    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    out_dir = tmp_path / ".sd"
    assert report["ast_symbols"]["confidence"] == "real-ast"
    assert report["ast_artifact"] == str(out_dir / "ast-symbols.json")


def test_sec_builds_entrypoint_dangerous_behavior_probe_plan(tmp_path, capsys):
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "scripts": {"dev": "next dev", "test": "vitest run"},
                "bin": {"sample-cli": "bin/cli.js"},
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "cli.js").write_text("#!/usr/bin/env node\nconsole.log('ok')\n", encoding="utf-8")
    src = tmp_path / "src" / "app" / "api" / "jobs"
    src.mkdir(parents=True)
    (src / "route.ts").write_text(
        "\n".join(
            [
                "export async function GET() { return Response.json({ ok: true }) }",
                "export async function POST(req: Request) { return exec(await req.text()) }",
            ]
        ),
        encoding="utf-8",
    )

    assert sdctl.main(["--json", "scan", str(tmp_path)]) == 0
    capsys.readouterr()
    rc = sdctl.main(["--json", "sec", str(tmp_path)])

    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    out_dir = tmp_path / ".sd"
    routes = {entry["label"] for entry in report["entrypoint_inventory"]["entrypoints"]}
    assert "GET /api/jobs" in routes
    assert "POST /api/jobs" in routes
    assert "package bin sample-cli" in routes
    assert report["dangerous_behavior_inventory"]["summary"]["total"] == 1
    assert report["dangerous_behavior_inventory"]["behaviors"][0]["call"] == "exec"
    assert report["security_probe_plan"]["summary"]["candidate_probes"] == 1
    probe = report["security_probe_plan"]["probes"][0]
    assert probe["entrypoint"]["label"] == "POST /api/jobs"
    assert probe["dangerous_behavior"]["call"] == "exec"
    assert probe["relationship"] == "same-file"
    assert probe["runtime_test"]["method"] == "POST"
    assert probe["runtime_test"]["path"] == "/api/jobs"
    assert "start the application" in probe["runtime_test"]["setup_notes"][0]
    assert report["security_entrypoint_artifact"] == str(out_dir / "security-entrypoints.json")
    assert (out_dir / "security-entrypoints.json").exists()
    assert report["security_report_artifact"] == str(out_dir / "SECURITY_SCAN_REPORT.md")
    report_text = (out_dir / "SECURITY_SCAN_REPORT.md").read_text(encoding="utf-8")
    assert "## Entrypoints" in report_text
    assert "POST /api/jobs" in report_text
    assert "## Runtime Probe Plan" in report_text


def test_sec_detects_go_serve_mux_method_patterns(tmp_path, capsys):
    server = tmp_path / "internal" / "server"
    server.mkdir(parents=True)
    (server / "server.go").write_text(
        "\n".join(
            [
                "package server",
                "",
                "import \"net/http\"",
                "",
                "func routes(mux *http.ServeMux) {",
                "    mux.HandleFunc(\"POST /api/login\", handleLogin)",
                "    mux.HandleFunc(\"GET /api/state\", withAuth(handleState))",
                "    mux.HandleFunc(\"DELETE /api/whitelist/{id}\", handleDelete)",
                "}",
                "",
                "func handleLogin(w http.ResponseWriter, r *http.Request) {}",
                "func handleState(w http.ResponseWriter, r *http.Request) {}",
                "func handleDelete(w http.ResponseWriter, r *http.Request) {}",
            ]
        ),
        encoding="utf-8",
    )

    rc = sdctl.main(["--json", "sec", str(tmp_path)])

    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    labels = {entry["label"] for entry in report["entrypoint_inventory"]["entrypoints"]}
    assert "POST /api/login" in labels
    assert "GET /api/state" in labels
    assert "DELETE /api/whitelist/{id}" in labels
    entry = next(entry for entry in report["entrypoint_inventory"]["entrypoints"] if entry["label"] == "POST /api/login")
    assert entry["method"] == "POST"
    assert entry["route"] == "/api/login"
    assert entry["symbol"] == "handleLogin"
    assert entry["framework_hint"] == "net/http ServeMux"
    wrapped = next(entry for entry in report["entrypoint_inventory"]["entrypoints"] if entry["label"] == "GET /api/state")
    assert wrapped["symbol"] == "handleState"


def test_sec_reports_go_dangerous_calls_and_probe_plan(tmp_path, capsys):
    (tmp_path / "server.go").write_text(
        "\n".join(
            [
                "package main",
                "",
                "import (",
                "    \"context\"",
                "    \"net/http\"",
                "    \"os/exec\"",
                ")",
                "",
                "func routes() { http.HandleFunc(\"POST /run\", run) }",
                "func run(w http.ResponseWriter, r *http.Request) {",
                "    exec.CommandContext(context.Background(), \"true\").Run()",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    rc = sdctl.main(["--json", "sec", str(tmp_path)])

    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    behaviors = report["dangerous_behavior_inventory"]["behaviors"]
    assert behaviors[0]["call"] == "exec.CommandContext"
    assert behaviors[0]["caller"] == "run"
    assert behaviors[0]["category"] == "command execution"
    probe = report["security_probe_plan"]["probes"][0]
    assert probe["entrypoint"]["label"] == "POST /run"
    assert probe["dangerous_behavior"]["call"] == "exec.CommandContext"


def test_sec_includes_protocol_entrypoints_not_main_functions(tmp_path, capsys):
    samples = {
        "main.go": 'package main\nimport "net/http"\nfunc main() { http.HandleFunc("/go", handler) }\nfunc handler(w http.ResponseWriter, r *http.Request) {}\n',
        "rpc.go": 'package main\nfunc wire(server *grpc.Server, svc GreeterServer) { pb.RegisterGreeterServer(server, svc) }\n',
        "src/main.rs": "fn main() { println!(\"ok\"); }\n",
        "App.java": '@RestController class App { public static void main(String[] args) {} @GetMapping("/java") String run() { return "ok"; } }\n@ServerEndpoint("/java-ws") class Socket {}\nclass XmlIn { void parse(String x) { DocumentBuilderFactory.newInstance(); } }\n',
        "main.c": "int main(void) { return 0; }\n",
        "main.cpp": "int main() { return 0; }\n",
        "Program.cs": "class Program { static void Main(string[] args) {} }\n",
        "Main.kt": "fun main() { println(\"ok\") }\n",
        "App.swift": "func main() { print(\"ok\") }\n",
        "app.rb": "get '/ruby' do\n  'ok'\nend\n",
        "index.php": "<?php function main() { echo 'ok'; }\n",
        "script.sh": "#!/usr/bin/env bash\necho ok\n",
        "api.py": "from fastapi import FastAPI\nimport xml.etree.ElementTree as ET\napp = FastAPI()\n@app.post('/py')\ndef create():\n    return {'ok': True}\n@app.websocket('/py-ws')\ndef ws():\n    pass\ndef parse(payload):\n    return ET.fromstring(payload)\n",
        "server.ts": "import { WebSocketServer } from 'ws';\nnew WebSocketServer({ path: '/ts-ws' });\n",
        "service.proto": 'syntax = "proto3"; service Greeter { rpc SayHello (HelloRequest) returns (HelloReply); }\n',
    }
    for rel_path, content in samples.items():
        path = tmp_path / rel_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    assert sdctl.main(["--json", "sec", str(tmp_path)]) == 0
    report = json.loads(capsys.readouterr().out)

    entrypoints = report["entrypoint_inventory"]["entrypoints"]
    labels = {entry["label"] for entry in entrypoints}
    kinds = report["entrypoint_inventory"]["summary"]["by_kind"]
    assert "ruby rack route /ruby" in labels
    assert "POST /py" in labels
    assert "WS /py-ws" in labels
    assert "WS /ts-ws" in labels
    assert "GET /java" in labels
    assert "WS /java-ws" in labels
    assert "GET /go" in labels
    assert "RPC grpc Greeter" in labels
    assert "RPC proto Greeter.SayHello" in labels
    assert "XML parser api.py" in labels
    assert "XML parser App.java" in labels
    assert "language-main" not in kinds
    assert "script" not in kinds
    assert kinds["http-route"] >= 4
    assert kinds["websocket"] >= 3
    assert kinds["rpc"] >= 2
    assert kinds["xml-parser"] >= 2


def test_default_invocation_runs_all_steps(tmp_path, capsys):
    (tmp_path / "app.ts").write_text("export function GET() { return Response.json({ ok: true }) }", encoding="utf-8")

    rc = sdctl.main(["--json", str(tmp_path)])

    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert report["steps"]["init"]["git_initialized"] is True
    assert report["steps"]["scan"]["ast_symbols"]["confidence"] == "real-ast"
    assert report["steps"]["sec"]["ast_source"] == "artifact"
    assert report["steps"]["review"]["chief_planner"]["goal"] == "dialectical project review"
    assert (tmp_path / ".sd" / "ast-symbols.json").exists()
    assert (tmp_path / ".sd" / "recovery-ledger.md").exists()
    assert not (tmp_path / "AGENTS.md").exists()


def test_all_subcommand_runs_all_steps(tmp_path, capsys):
    (tmp_path / "app.py").write_text("def hello():\n    return 'ok'\n", encoding="utf-8")

    rc = sdctl.main(["--json", "all", str(tmp_path)])

    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert list(report["steps"]) == ["init", "scan", "sec", "review"]
    assert report["steps"]["scan"]["graph"]["generator"] == "sdctl scan"


def test_sd_wrapper_runs_default_flow(tmp_path):
    (tmp_path / "app.py").write_text("def hello():\n    return 'ok'\n", encoding="utf-8")
    wrapper = Path(__file__).resolve().parents[1] / "sd"

    proc = subprocess.run(
        [str(wrapper), "--json", str(tmp_path)],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )

    report = json.loads(proc.stdout)
    assert list(report["steps"]) == ["init", "scan", "sec", "review"]
    assert (tmp_path / ".sd" / "ast-symbols.json").exists()
