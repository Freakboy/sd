# SD

[English](README.md) | [使用说明](docs/USAGE.md) | [图谱说明](docs/GRAPH.md) | [安全扫描](docs/SECURITY.md)

SD 是一个面向编码代理的项目启动控制器。它解决的不是“怎么多写一点代码”，而是“代理刚接手项目时，怎样少犯那些一开始就埋下的错”。

真实项目里，麻烦通常不是从实现开始的：

- 还没读 `README`、`AGENTS.md`、`CLAUDE.md`，代理就开始改代码。
- Git 状态没看清，用户已有改动和生成产物混在一起。
- 静态扫描把文本匹配说成 AST，把同文件调用提示说成跨文件调用链。
- 安全扫描看到了 `exec.CommandContext`、`os.WriteFile`，却没识别出真实 HTTP 接口。
- 图谱文件生成了，但看不出“入口在哪里、handler 是谁、风险点在哪个文件”。

SD 专门处理这类“开工前五分钟”的问题。它会读取项目规则、检查或初始化 Git、写恢复记录、用 Tree-sitter 生成 AST 证据、输出离线交互式图谱，并生成入口点优先的安全报告。

## 你会得到什么

对目标项目运行 SD 后，会生成：

- 恢复记录：记录仓库、分支、HEAD、状态和恢复命令，方便后续代理接手。
- AST 清单：基于 Tree-sitter 的多语言结构扫描。
- 交互式图谱：能看文件、接口、handler、符号和危险调用。
- 安全报告：从外部入口点出发，而不是只罗列可疑 API。
- 证据等级：明确区分 `real-ast`、`heuristic`、`real-call-chain` 等，不夸大结论。
- 隔离产物：所有生成文件默认放在目标项目 `.sd/` 下。

SD 会刻意保持诚实：当前 `calls` 边只是结构提示，不是完整跨文件调用链，也不是污点分析。

## 快速使用

运行完整流程：

```bash
./sd /path/to/project
```

等价于：

```bash
./sd all /path/to/project
```

常用命令：

```bash
./sd init /path/to/project
./sd scan /path/to/project
./sd sec /path/to/project
./sd review /path/to/project
```

也可以直接使用脚本：

```bash
scripts/sdctl-run.sh all /path/to/project
python scripts/sdctl.py --json scan /path/to/project
```

推荐优先使用 `./sd` 或 `scripts/sdctl-run.sh`，因为它会把 Tree-sitter 依赖安装到 SD 自己的缓存环境，不污染目标项目。

## 命令说明

- `all`：依次运行 `init`、`scan`、`sec`、`review`。
- `init`：检查或初始化 Git，写入 SD 恢复记录。
- `scan`：读取项目规则、语言清单、测试命令、解析器状态，生成 AST 和图谱产物。
- `sec`：识别外部入口点、危险行为和运行时探测候选。
- `review`：为计划、补丁或实现准备多角色审查框架。

## 生成文件

SD 会写入目标项目：

```text
<target>/.sd/
```

主要文件：

- `recovery-ledger.md`：恢复记录。
- `ast-symbols.json`：AST 和符号清单。
- `tree-sitter-graph.json`：图谱数据。
- `tree-sitter-graph.html`：离线交互式图谱。
- `TREE_SITTER_GRAPH_REPORT.md`：图谱摘要。
- `security-entrypoints.json`：入口点、危险行为和探测计划。
- `SECURITY_SCAN_REPORT.md`：面向人的安全扫描报告。

SD 只会自动维护 `.sd/` 这一条忽略规则，不会随意把业务目录加入 `.gitignore`。

## 图谱怎么看

打开：

```text
<target>/.sd/tree-sitter-graph.html
```

建议这样看：

1. 用 `Path View` 看 `文件 -> 接口 -> handler`。
2. 用 `Risk View` 看 `文件 -> 危险调用`。
3. 搜索接口、文件或危险 API，例如 `login`、`server.go`、`exec.CommandContext`。

常见节点：

- `file`：源码文件。
- `route`：HTTP 接口。
- `symbol`：函数、方法或 handler。
- `dangerous_call`：命令执行、文件写入、删除等敏感调用。

常见边：

- `exposes_route`：文件暴露接口。
- `implemented_by`：接口由哪个 handler 实现。
- `uses_dangerous_call`：文件使用危险 API。
- `calls`：同文件结构调用提示。

## 安全扫描怎么看

运行：

```bash
./sd sec /path/to/project
```

查看：

```text
<target>/.sd/SECURITY_SCAN_REPORT.md
```

报告会列出：

- 外部入口点。
- 危险行为。
- 运行时探测候选。
- 可用和缺失的安全工具。

入口点和危险调用同时存在，不等于漏洞成立。你还需要验证可达性、权限、输入控制、校验逻辑和实际副作用。

## 证据等级

- `real-ast`：有解析器支持的 AST 证据。
- `real-call-chain`：有真实调用图、编译器索引、CodeQL 或等价工具证明。
- `rule-match`：高信号规则匹配，但没有完整路径证明。
- `heuristic`：启发式线索。
- `unknown`：未检查或不支持。

当前 SD 能发现入口和风险点，但不能准确证明跨文件项目级调用链。跨文件调用链需要语言原生工具，例如 Go SSA、CodeQL、Semgrep taint mode 或编译器索引。

## 更多文档

- [使用说明](docs/USAGE.md)
- [图谱说明](docs/GRAPH.md)
- [安全扫描](docs/SECURITY.md)
- [docs 中文镜像](docs/zh-CN/README.md)

## 开发

运行测试：

```bash
pytest -q
```
