<p align="center">
  <img src="docs/assets/traffic-icon.svg" alt="traffic 图标" width="124" height="124">
</p>

<h1 align="center">traffic</h1>

<p align="center">
  <strong>面向网站应急响应的流量采集、离线还原与取证工具</strong><br>
  把 HTTP / HTTPS 请求、响应、检测依据与网络证据，放进同一个可回看、可核验的会话。
</p>

<p align="center">
  <a href="https://github.com/Sunmedalia/traffic/actions/workflows/ci.yml"><img src="https://github.com/Sunmedalia/traffic/actions/workflows/ci.yml/badge.svg" alt="Checks"></a>
  <a href="https://github.com/Sunmedalia/traffic/releases"><img src="https://img.shields.io/github/v/release/Sunmedalia/traffic?color=197a69" alt="Release"></a>
  <img src="https://img.shields.io/badge/Go-1.26.7%2B-00ADD8?logo=go&logoColor=white" alt="Go 1.26.7+">
  <img src="https://img.shields.io/badge/采集-Linux%20%7C%20Windows-1e3246" alt="采集平台 Linux 与 Windows">
  <img src="https://img.shields.io/badge/分析-终端%20%7C%20Web%20%7C%20JSON-0f766e" alt="终端、Web 与 JSON 分析">
</p>

<p align="center">
  <a href="#界面预览">界面预览</a> ·
  <a href="#下载与安装">下载安装</a> ·
  <a href="#快速开始">快速开始</a> ·
  <a href="#采集与离线分析分离">架构设计</a> ·
  <a href="#采集后端选型">采集后端</a> ·
  <a href="#分析界面与工具">分析工具</a> ·
  <a href="#完整性判断与资源边界">完整性与边界</a> ·
  <a href="docs/guide.md">使用手册</a>
</p>

---

## 为什么使用 traffic

网站突发入侵或排查疑难请求时，常见痛点是：**抓包工具只剩密文或难以检索、在线 WAF/解析逻辑太重不敢上生产、取证材料散落在多处难以留档**。

`traffic` 采用**采集与分析彻底分离的双二进制架构**：目标机只运行轻量采集器 `traffic` 落盘原始证据；停采后将目录拷贝到分析机，由 `traffic-console` 离线完成 TCP/HTTP 还原、规则检测与交互式排查，并导出带 `SHA-256` 清单的证据包。

| 🛰️ 轻量采集（`traffic`） | 🔍 离线分析（`traffic-console`） | 🗂️ 可核验证据 |
| :--- | :--- | :--- |
| 网卡抓包 + 可选 HTTPS 明文探针（无需安装 CA） | 概览、时间线、请求、告警聚合、采集健康视图 | 不可变原始流量（PCAP + TLS 原始事件） |
| 零 SQLite / 零协议还原依赖，按内存与核数动态限流 | 组合筛选、URL 多次解码匹配、参数/解码工作台 | 规则修改零拷贝复用重建库，结果可原子回滚 |
| 丢包、拥塞、探针缺口与退出状态全部显式记录 | 终端、Web、JSON 命令共享同一份分析结果 | 按单条请求导出正文、关联包、元数据与 `sha256.json` |

```mermaid
flowchart LR
    A["目标服务（Nginx / Apache / Tomcat / IIS）"] -->|"网络包 / 明文探针"| B["traffic capture"]
    B --> C[("只读原始会话：PCAP · TLS · status")]
    C -->|"复制到分析机"| D["traffic-console analyze"]
    D --> E[("reconstruction + analysis 不可变 SQLite")]
    E --> F["终端 TUI · Web · JSON"]
    E --> G["证据 ZIP + SHA-256"]
```

> [!IMPORTANT]
> **当前发布边界**：HTTP/2 已有有界解析与自动化回归，但完整后端实机矩阵仍待验收；持续高负载下仍存在接收队列溢出样本，低影响门槛、八小时长压和部分后端排空确认尚未完成。已知缺口与实测记录见 [优化进度](OPTIMIZATION.md)、[验证记录](VALIDATION.md)、[边界审核](docs/boundary-review-2026-11-17.md) 与 [代码审计优化清单](docs/audit-optimization-2026-12-01.md)。

---

## 界面预览

<table>
  <tr>
    <td width="50%"><img src="docs/assets/tui/02-overview.png" alt="终端概览：指标、时间线、规则与来源分布"></td>
    <td width="50%"><img src="docs/assets/tui/06-detail-side.png" alt="终端详情：请求与响应左右并排"></td>
  </tr>
  <tr>
    <td align="center"><sub><b>终端 · 概览</b>：指标卡、请求与告警时间线、规则 / 来源 / 级别 / 状态分布</sub></td>
    <td align="center"><sub><b>终端 · 详情</b>：请求与响应同屏并排，支持左右 / 上下 / 单独切换与列宽拖动</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/assets/web/web-request-desktop.png" alt="Web 请求列表与详情"></td>
    <td width="50%"><img src="docs/assets/web/web-session-analysis.png" alt="Web 分析会话对话框"></td>
  </tr>
  <tr>
    <td align="center"><sub><b>Web · 请求</b>：组合筛选栏、时间线刷选、可调列宽与请求 / 响应详情</sub></td>
    <td align="center"><sub><b>Web · 规则与分析</b>：选择内置或自定义 YAML 规则后台重跑分析</sub></td>
  </tr>
</table>

<details>
<summary><b>查看更多界面截图（终端 & Web）</b></summary>

| | |
| :---: | :---: |
| <img src="docs/assets/tui/01-sessions.png" alt="会话列表"><br><sub>终端 · 会话列表（按日期分组）</sub> | <img src="docs/assets/tui/05-requests-timeline.png" alt="在时间线上选择时间范围"><br><sub>终端 · 列表时间线刷选时间范围</sub> |
| <img src="docs/assets/tui/07-detail-stack.png" alt="请求与响应上下排列"><br><sub>终端 · 详情上下布局</sub> | <img src="docs/assets/tui/09-detail-params.png" alt="参数标签"><br><sub>终端 · 参数标签（Enter 送入解码）</sub> |
| <img src="docs/assets/tui/10-detail-alerts.png" alt="检测依据"><br><sub>终端 · 记录信息与检测依据</sub> | <img src="docs/assets/tui/11-decoder.png" alt="解码工具"><br><sub>终端 · 链式解码工作台（JWT）</sub> |
| <img src="docs/assets/tui/12-filter.png" alt="筛选面板"><br><sub>终端 · 组合筛选面板</sub> | <img src="docs/assets/web/web-request-expanded-info.png" alt="Web 展开记录详情"><br><sub>Web · 展开连接、探针与完整性元数据</sub> |

<sub>截图均使用示例数据生成。</sub>

</details>

---

## 下载与安装

从 [GitHub Releases](https://github.com/Sunmedalia/traffic/releases) 下载对应系统、架构与组件的发行包，并用同版本 `SHA256SUMS` 校验完整性。**采集器（`traffic`）和分析器（`traffic-console`）分开打包，建议配对使用同一版本。**

| 平台 | 采集器 `traffic` | 分析器 `traffic-console` |
| :--- | :--- | :--- |
| Ubuntu x64 / ARM64 | `traffic-v0.1.8-ubuntu-{amd64,arm64}.tar.gz` | `traffic-console-v0.1.8-ubuntu-{amd64,arm64}.tar.gz` |
| CentOS 7+ x64 / ARM64 | `traffic-v0.1.8-centos7-{amd64,arm64}.tar.gz` | `traffic-console-v0.1.8-centos7-{amd64,arm64}.tar.gz` |
| Windows x64 | `traffic-v0.1.8-windows-amd64.zip` | `traffic-console-v0.1.8-windows-amd64.zip` |

```bash
# 示例：Ubuntu x64（CentOS 请替换为 centos7-amd64）
tar -xzf traffic-v0.1.8-ubuntu-amd64.tar.gz
cd traffic-v0.1.8-ubuntu-amd64
./traffic --cn-help
sudo ./traffic doctor
```

- **Linux 开箱即用**：主程序静态链接 `libpcap`，采集包内置配套 eCapture、Java Agent 及 glibc 2.17 基线的 OpenSSL 预加载库；CentOS 7 无 CO-RE BTF 时需在业务启动阶段加载预加载库（程序不会重启业务服务）。
- **Windows 零外置依赖**：采集包内置签名 WinDivert 驱动、Python、Frida 与探针脚本，**无需安装 Npcap 或系统 Python**；请完整解压后在管理员终端运行，不要单独复制 `.exe`（详见 [Windows 随包依赖](docs/windows-dependencies.md)）。
- **环境自检与目录约定**：`traffic doctor` 输出中文自检报告（脚本可用 `--json`）；默认在程序旁创建 `sessions/`、`exports/`、`rules/`（源码 `bin/` 构建时位于项目根目录），也可通过 `--data-dir` / `--output` / `--rules-dir` 显式指定。

<details>
<summary><b>从源码构建（含可选 FTS5 全文索引加速）</b></summary>

需要 Go 1.26.7+、CGO 与 C 编译器（Linux 还需 `libpcap-dev`）：

```bash
sudo apt-get update && sudo apt-get install -y build-essential libpcap-dev git
# 默认克隆 main 分支（含 Engine 9 双库分离与可选 FTS5）；需对应已发布版本时可加 --branch v0.1.8
git clone https://github.com/Sunmedalia/traffic.git
cd traffic
./scripts/build-linux.sh
```

- **macOS 仅构建分析器**：`go build -o bin/traffic-console ./cmd/traffic-console`
- **启用 SQLite FTS5 trigram 关键词检索加速**（`main` 分支可选）：`go build -tags fts5 -o bin/traffic-console ./cmd/traffic-console`
- 更多平台交叉编译与探针构建说明见 [分平台构建](docs/guide.md#构建分平台)。

</details>

---

## 快速开始

### 1. 采集 HTTP 或 HTTPS 流量

```bash
# 场景 A：仅采明文 HTTP（--no-tls 不启动 TLS 探针）
sudo ./traffic capture --no-tls --ports 80,8080 \
  --duration 60s --output ./sessions/first-capture

# 场景 B：现代 Linux OpenSSL 服务（默认自动使用随包 eCapture 采集 HTTPS 明文）
sudo ./traffic doctor --service nginx --ports 443
sudo ./traffic capture --service nginx --ports 443 \
  --duration 60s --output ./sessions/https-capture
```

- 省略 `--interfaces` 时，Linux 默认监听 `any`（含回环），Windows WinDivert 默认覆盖本机接口与回环；省略 `--output` 时自动存入默认 `sessions/` 目录。
- `Ctrl+C` 会触发有序排空并保存摘要；**注意**：eCapture 附加存在启动窗口，请用已知请求的唯一标识核对采集完整度，不要仅凭 `attached` 或零丢弃判定采全。

### 2. 停采后在分析机还原与检测

```bash
# 将会话目录复制到分析机后执行本地分析
./traffic-console analyze --session ./sessions/first-capture

# 追加自定义规则文件重跑分析（只读原始流量，不重新抓包）
./traffic-console analyze --session ./sessions/first-capture --rules ./rules/custom.yaml
```

### 3. 在终端、浏览器或命令行查看与导出

```bash
# 中文终端界面（无参数时进入会话选择页）
./traffic-console --session ./sessions/first-capture

# 浏览器 Web 界面（按终端打印的带令牌地址打开）
./traffic-console web --session ./sessions/first-capture

# 命令行 JSON 查询与证据导出（导出前需先停止采集）
./traffic-console events --session ./sessions/first-capture --severity medium
./traffic-console export REQUEST_ID --session ./sessions/first-capture --out ./evidence.zip
```

---

## 采集与离线分析分离

`traffic capture` / `traffic import` 在目标机上**只负责落盘原始网络包、探针明文事件和状态文件**，不包含 SQLite、TCP 重组或规则匹配代码；所有重计算均在分析机由 `traffic-console analyze` 完成：

- **重建与分析双库分离（Engine 9）**：首次分析生成只读且按需压缩正文的 `reconstruction-*.sqlite`，规则命中、索引与元数据写入轻量的 `analysis-*.sqlite`。**修改规则后再次分析直接复用重建库**，无需重放 PCAP 或重复复制大体积报文 BLOB。
- **原子发布与安全回滚**：分析在会话目录内的 `.analysis-build-*.sqlite`（带伴生锁，崩溃残留可在下次发布时自动回收）中构建，完成后重命名并原子更新 `analysis-current.json`（含目录 `fsync`）。失败或取消不会破坏上次完整结果，原始 PCAP 与 TLS 事件全程保持只读。
- **正文检测上限可调**：本地还原与规则检测默认单侧正文上限 `1 MiB`，可通过 `--request-limit` / `--response-limit` 最高调至 `16 MiB` 后重跑（仅重读已保存原始流量，不能补回采集阶段遗漏的字节）。
- **向后兼容**：旧版（≤ v0.1.2）带 `index.sqlite` 的会话仍可直接浏览与追加规则分析，不会改写原索引。

<details>
<summary><b>从 v0.1.2 及更早版本升级说明</b></summary>

v0.1.3 起改为采集与本地分析分离架构（v0.1.2 旧发行包用法见 [v0.1.2 发布说明](docs/releases/v0.1.2.md)）：

- `--request-limit`、`--response-limit`、`--rules`、`--scan-window`、`--scan-paths`、`--alert-webhook` 已迁移至 `traffic-console analyze`；
- 规则语法校验改用 `traffic-console rules check FILE`；
- `--retention` 已移除；`--no-detect` 仅保留为采集器兼容参数；
- 升级后，新采集的会话请先运行 `traffic-console analyze` 再打开浏览。

</details>

---

## 采集后端选型

| 目标环境 | 采集方式 | 需重启目标服务 | 主要边界 |
| :--- | :--- | :---: | :--- |
| 明文 HTTP | `--no-tls` | 否 | 仅明文协议与指定端口 |
| Linux Nginx / Apache | 随包 eCapture / eBPF | 否 | 依赖内核 BTF/uprobe、动态 `libssl` 与附加启动窗口 |
| 通用 OpenSSL 进程 | `--service openssl --pid N` | 否 | 需指定目标 PID；自定义 BIO 需逐项核对 |
| 旧内核 / 无 BTF（如 CentOS 7） | OpenSSL `LD_PRELOAD` | **是** | 需业务启动时显式加载；队列丢弃与退出尾部存在边界 |
| Tomcat NIO（独立或 `java -jar`） | `--java-attach` | 否 | JDK 8+；目标 JVM 需允许动态 attach |
| Windows IIS | WinDivert + IIS 探针 | 否 | 随包自动配置 Frida；附加前已存在的异步接收可能漏采 |
| Windows Nginx / Apache | WinDivert + OpenSSL 探针 | 否 | 静态 OpenSSL 按二进制哈希匹配 profile |
| 已有明文 HTTP PCAP | `traffic import` | 不涉及 | 加密 HTTPS PCAP 无法离线还原明文 |

各平台实机样本覆盖矩阵见 [验证范围](docs/guide.md#验证范围)，各后端复制即用命令见 [常见场景](docs/guide.md#常见场景复制即用)。

---

## 分析界面与工具

终端（TUI）与 Web 读取同一份分析结果，页面结构、筛选能力与交互逻辑保持一致；JSON 子命令便于脚本集成和归档。

### 🖥️ 中文终端界面（TUI）

执行 `traffic-console` 默认进入会话列表（按日期分组，仅单个会话时直接进入），打开会话后提供四个视图：

| 视图 | 核心能力 |
| :--- | :--- |
| **1 概览** | 6 项采集/告警指标卡；请求与告警时间线（支持键盘/鼠标框选时段）；命中规则、来源地址、告警级别、响应状态分布及最近告警，`Enter` 直达对应请求 |
| **2 请求** | 顶部联动时间线（`t` 选时段）；详情包含 **请求/响应**（左右/上下/单独排版）、**参数**、**解码**、**解压正文**、**检测依据** |
| **3 告警** | 逐条列表，`v` 切换按规则 / 按来源聚合视图，聚合行 `Enter` 下钻 |
| **4 健康** | 集中展示已知缺口、排空状态、探针退出确认、资源限制与采集错误 |

> [!TIP]
> **全鼠标交互**：支持点击标签、列表行、详情页签、筛选标签与底部提示；支持滚轮、右侧滚动条拖动、列边界 `╎` 调宽、列表/详情分隔线拖动以及时间线拖选；右键返回上一层。需要用终端自由划词复制时按 `M` 一键切换鼠标模式。

<details>
<summary><b>终端常用快捷键</b></summary>

| 快捷键 | 说明 |
| :--- | :--- |
| `1`–`4` · `s` | 切换页面 · 返回会话列表 |
| `/` · `x` | 打开组合筛选面板（关键词、URL 解码匹配、级别、状态、方法、隐藏静态资源、排除词、参数、来源、规则、服务、时段） · 清空筛选 |
| `Enter` · `Esc` | 打开详情或下钻 · 返回上一层 |
| `j` / `k` · `↑` / `↓` | 详情页切换上下条 · 滚动内容 |
| `[` / `]` · `L` · `<` / `>` | 切换详情页签 · 切换请求/响应排版（左右 / 上下 / 单独） · 调整列表与详情宽度比例 |
| `d` · `f` · `i` | 打开链式解码工具（URL / Base64 / Hex / HTML / Unicode / JWT / Gzip） · 切换 JSON 格式化 · 展开记录元数据 |
| `c` / `m` / `H` / `S` | 一键按来源 / 规则 / Host / 服务筛选（再按取消） |
| `A` | 打开分析面板，选择内置或规则目录中的规则重跑分析 |
| `e` · `y` · `Y` | 导出证据 ZIP · 复制请求 ID · 复制当前页签内容 |
| `空格` · `r` · `z` · `M` | 暂停/恢复刷新 · 立即刷新 · 切换本地时间 / UTC · 开关鼠标操作 |

光标离开最新行后列表自动定格，按 `g` 回到顶部恢复跟随。终端内按 `?` 可查看完整快捷键，详见 [终端界面指南](docs/guide.md#终端界面)。

</details>

### 🌐 Web 控制台与规则工作台

```bash
./traffic-console web --session ./sessions/first-capture
# 默认仅监听 127.0.0.1:8080，远程查看推荐通过 SSH 端口转发：
ssh -L 8080:127.0.0.1:8080 user@capture-host
```

- **浏览与排查**：提供概览、时间线刷选、组合筛选与多次 URL 解码匹配、命中片段高亮、可拖动列宽与分栏详情、JSON 格式化、链式解码工具及一键证据导出；URL 保留当前视图状态，持令牌可共享链接。超大请求/响应默认展示 `256 KiB` 安全预览以保持页面流畅，完整正文仍可通过「导出证据」获取。
- **规则管理与实时试跑（`#/rules`）**：支持新建、导入、编辑、实时校验、下载、删除自定义 YAML 规则文件，并支持**在不改写会话的前提下**挑选真实会话请求或粘贴原始 HTTP 报文即时测试规则命中效果。
- **后台重分析**：Web 顶栏「分析」或终端 `A` 可选择规则目录（默认程序旁 `rules/`，支持 `--rules-dir` 覆盖）启动或取消后台分析，完成后自动刷新视图。[规则目录说明 →](rules/README.md)

### 🧾 命令行 JSON 查询与证据导出

```bash
./traffic-console status --session ./sessions/https-capture
./traffic-console requests --session ./sessions/https-capture --limit 50 --service nginx
./traffic-console events --session ./sessions/https-capture --severity medium
./traffic-console show REQUEST_ID --session ./sessions/https-capture
./traffic-console export REQUEST_ID --session ./sessions/https-capture --out ./evidence.zip
./traffic-console rules check ./rules/custom.yaml
```

> `--severity medium` 表示匹配中危及以上告警；导出证据 ZIP 前必须停止采集，且不会覆盖已有同名文件。

---

## 完整性判断与资源边界

```text
sessions/<host>/<date>/<session>/
├── manifest.json              构建版本、主机与采集条件
├── status.json                心跳、计数、资源限制与退出状态
├── gaps.jsonl                 显式记录的已知缺口与计量单位
├── analysis-current.json      本地分析成功后原子写入的当前结果指针
├── reconstruction-*.sqlite    只读压缩重建库（改规则重分析零拷贝复用）
├── analysis-*.sqlite          薄分析库（索引、归一化告警与规则快照）
├── packets/                   顺序分段 PCAP（HTTPS 流量保持原始密文）
├── tls/stream.jsonl           探针采集的 TLS 明文原始事件（按需生成）
└── logs/                      采集器与探针诊断日志
```

| 核查维度 | 关键字段 / 文件 | 判读原则 |
| :--- | :--- | :--- |
| **已知丢失** | `gap_counts`、`gaps.jsonl`、`tls_dropped`、`queue_dropped`、`dropped` | 各字段计量单位不同（包 / 事件 / 队列项），不可直接相加当作漏采请求数 |
| **未知覆盖** | `tls_coverage=unverified`、`tls_missing_estimate=null` | 探针附加窗口与盲区无法事后量化，零观测丢弃不等于 100% 采全 |
| **退出确认** | `drain_state`、`probe_exits` | 区分数据排空、hook 恢复与进程退出状态；辅助进程退出不代表目标内探针已完全卸载 |

- **磁盘与写盘背压**：PCAP 分段顺序保留，达到会话磁盘预算（`--disk-limit-mib`，默认 `2048 MiB`，实时原子计数并计入在途队列字节）或剩余空间低于保留阈值（`--min-free-mib`，默认文件系统容量 5%，范围 `512 MiB–10 GiB`）时自动停采；`--evidence-backpressure` 支持 `strict`（默认，写盘拥塞即停采）或 `drop`（按完整事件丢弃并记入 `gaps.jsonl` 继续采集，磁盘满/I/O 硬错误始终停采）。
- **资源隔离**：采集器及子进程默认预算 `256 MiB` 内存（`--collector-memory-mib`，并据此与 CPU 核数动态缩放 eCapture `--mapsize` 及内部缓冲）、单核 `50%` CPU（`--collector-cpu-percent`）、`nice 10`（Windows 为低于正常优先级）；该预算不包含目标业务进程内探针开销。完整参数见 [资源与证据限制](docs/guide.md#资源与证据限制)。

---

## 文档与开发

| 入口 | 内容 |
| :--- | :--- |
| 📘 [使用手册](docs/guide.md) | 各后端操作步骤、规则格式、终端/Web 详述、Windows 指南、参数速查、回滚与排障 |
| ✅ [验证记录](VALIDATION.md) | 实机环境、构建哈希、通过与失败样本记录 |
| 📈 [优化进度](OPTIMIZATION.md) | 已落地的性能机制、实测门槛与待验收项 |
| 🧭 [代码审计与优化清单](docs/audit-optimization-2026-12-01.md) | 安全/正确性修复（P0）、热路径与前后端响应优化（P1）及后续规划（P2） |
| 🏷️ [v0.1.8 发布说明](docs/releases/v0.1.8.md) | 本版变更与已知限制；历史版本见 [docs/releases](docs/releases) 与 [Releases](https://github.com/Sunmedalia/traffic/releases) |
| ⚖️ [第三方组件](THIRD_PARTY_NOTICES.md) | 随包依赖、探针与许可证声明 |

```bash
go test -race ./...
go vet ./...
test -z "$(gofmt -l cmd internal)"
```

CI 覆盖 Linux x64/ARM64、Windows 原生测试与构建、Java 17/21 Agent 及固定版本 eCapture 补丁回归；CI 通过不替代真实业务环境下的完整性与性能验收。发布包附带完整依赖许可证，WinDivert、Frida 与 eCapture 各自遵循其原始许可协议。
