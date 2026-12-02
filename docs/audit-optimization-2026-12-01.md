# 项目全面审查与优化清单（2026-12-01）

基于 `main` 分支 `c137132`（PR #44 合并后）对全仓库（`cmd/traffic`、`cmd/traffic-console`、`internal/{replay,packetio,session,index}`、`native/openssl-preload`、`java-agent`、`scripts/windows`、`patches/` 及 CI/构建脚本）的逐层源码审计结果。

已排除近期 PR #34–#44 已落地的优化（离线分析分离、`entries` 列存、BLOB 正文与重建复用、规则预筛选树、PCAP 异步写入、页缓存释放、私有 eCapture Unix 队列、Java agent 按通道追踪、preload 原子队列与懒条件变量、流式导出与 Webhook CGNAT/NAT64 拦截等）。

---

## P0：安全隐患、致命数据丢失与检测绕过（已完成代码修复与单元回归）

### P0-1. 采集器特权安全与本地提权（Root / Administrator）
- [x] **P0-1a Java Attach `/tmp` 符号链接提权与抢连**：`cmd/traffic/java.go`
  - 问题：root 创建 `/tmp/traffic-java-*` 后立即 `os.Chown(runtimeDir, t.UID, -1)`，随后在 `t.UID` 拥有的目录中创建并路径级 `os.Chown(staged)`、`os.Chown(config.Name())`，受控业务账号可借符号链接或目录重命名诱导 root `chown` 任意系统文件；且 `listener.Accept()` 仅受理一次连接，本地进程可抢连拒绝服务。
  - 修复：新增 `stageJavaRuntime`（保持 `runtimeDir` 归属采集器 UID，通过 `os.OpenRoot` + fd 级 `file.Chmod(0400)` / `file.Chown(t.UID, -1)` 落盘后再设为 `0711`）和 `acceptJavaProbe`（常量时间校验令牌、忽略非法抢连直至超时，且响应 `ctx` 取消）；已加 `TestStageJavaRuntimeReadOnlyFilesAndAcceptRetry`。
- [x] **P0-1b Preload Socket 符号链接竞争与多 UID 授权失效**：`cmd/traffic/preload_linux.go`
  - 问题：`net.ListenUnixgram` 后对路径执行 `os.Chmod`/`os.Chown` 跟随符号链接；多 UID `--openssl-preload-allow-uid` 仅将 socket 组改为 `allowedUIDs[0]` 的主组，其余不同主组 UID 会 `EACCES`。
  - 修复：新增 `ensureSafePreloadDir`（拒绝符号链接或组/其他可写父目录、`O_DIRECTORY|O_NOFOLLOW` 锚定 `dirfd`）与 `resolvePreloadSocketGroup`（校验所有非采集器 UID 存在共同组，否则显式报错），改用 `unix.Fstatat`/`Fchownat`/`Fchmodat`/`Unlinkat`；已加 `preload_linux_test.go` 回归。
- [x] **P0-1c `--output` / `--data-dir` 会话目录缺少符号链接与属主校验**：`cmd/traffic/output.go`、`output_unix.go`、`output_windows.go`
  - 问题：`prepareOutputDir` 直接 `os.MkdirAll` + `session.RestrictDirectory`（跟随符号链接），未做 `Lstat`/属主校验。
  - 修复：新增跨平台 `verifySafeOutputTarget` 拒绝符号链接及非当前 EUID 属主目录；已加 `output_test.go` 回归。
- [x] **P0-1d Windows Frida 运行目录权限继承与 `PATH` 可执行文件劫持**：`cmd/traffic/portable.go`、`cmd/traffic/portable_windows.go`
  - 问题：未先收缩 `runtime\frida` 继承写 ACL 就加 `IIS_IUSRS` RX，且通过 `PATH` 调用 `icacls.exe`。
  - 修复：在 `preparePortableProbeRuntime` 中先做符号链接校验并调用 `session.RestrictDirectory(iisRuntime)` 剥离继承写权限，再使用 `windows.GetSystemDirectory()` 绝对路径调用 `icacls.exe`。
- [x] **P0-1e OpenSSL 预加载库 setuid 提权与 `targets` 截断 Fail-Open**：`native/openssl-preload/traffic_openssl.c`
  - 问题：用于 `/etc/ld.so.preload` 时未检查 `getauxval(AT_SECURE)` / `geteuid()!=getuid()` 且使用 `getenv()`，普通用户可通过 `TRAFFIC_OPENSSL_CONFIG` + `debug_file` 诱导 setuid-root 进程任意写文件；`targets=` ≥ 256 字节、超行长或缺失时静默 fail-open 为通配符 `*`。
  - 修复：增加 `is_privileged_execution()`（特权执行时保持完全惰性但仍解析 `next_*` 透传符号）、改用 `secure_getenv()`、`O_NOFOLLOW` + `fstat` 校验配置文件属主与权限、`debug_path` 仅在 `targets` 匹配后生效、`targets` 缺失/为空/超长/截断一律 fail-closed；已加 `queue_test.c` `test_config_fail_closed` 并通过 glibc 2.17 x86_64/arm64 `-Wall -Wextra -Werror` 编译验证。

### P0-2. Console 安全、DoS 与符号链接外泄
- [x] **P0-2a `HEAD /api/rules/{name}` 误落入 `DELETE` 分支**：`cmd/traffic-console/web_rules.go`
  - 修复：`handleRuleFile` 改为显式 `switch r.Method`（`GET`/`HEAD` 读取、`PUT` 写入、`DELETE` 删除、`default` 返回 `405`）；已加 `TestWebRulesHEADDoesNotDelete`。
- [x] **P0-2b `w.jobMu` 持锁写 HTTP 响应可死锁**：`cmd/traffic-console/web_analysis.go`
  - 修复：`handleAnalyze`/`handleAnalysisStatus`/`handleAnalysisCancel` 改为锁内克隆快照、解锁后再写响应；已加 `TestWebAnalysisStatusDoesNotHoldJobMuAcrossNetworkWrite`。
- [x] **P0-2c `rulePrefilter` 嵌套 `OpConcat` 指数卡死 $O(2^k)$**：`cmd/traffic-console/rule_prefilter.go`
  - 修复：引入 `prefilterBuilder` 按 `*syntax.Regexp` 记忆化，并施加全局访问次数（1024）与星号展开次数（16）预算；已加 `TestRulePrefilterNestedStarsBoundedTime`（35 层嵌套 <10ms）。
- [x] **P0-2d 导出证据未对辅助文件/PCAP 防符号链接**：`cmd/traffic-console/export.go`、`internal/session/packets.go`
  - 修复：统一经 `os.OpenRoot(dir)` + `Lstat` `IsRegular()` 打开 `capture.lock`、`status.json`（上限 4 MiB）、`gaps.jsonl`（上限 32 MiB）和 `packets/*.pcap`；已加 `TestExportRejectsSymlinkAuxiliaryFiles` 与 `TestPacketFilesLayouts` 回归。

### P0-3. 致命采集、还原、告警丢失与规则绕过
- [x] **P0-3a 容器 TLS 采集被 `EvalSymlinks("/proc/<pid>/root/...")` 破坏**：`cmd/traffic/services.go`、`cmd/traffic/preflight.go`
  - 修复：新增 `resolveTargetLibrary` 对比 `/proc/self/ns/mnt` 与 `/proc/<pid>/ns/mnt`，跨 mount 命名空间时保留 `/proc/<pid>/root/...`；新增 `mappedOpenSSLLibrary` 完整解析含空格路径与 `(deleted)` 映射并在预检中明确拦截；已加 `TestContainerLibraryPreservesProcRootAndDetectsDeleted`。
- [x] **P0-3b Windows Frida `openssl-plaintext.js` 单次丢弃引发 50ms 全进程黑洞**：`scripts/windows/openssl-plaintext.js`
  - 修复：移除 `dropped ||` 阻断条件，改为在下一条正常事件入队前内联写入合并后的 `loss` 记录；已加 `test-iis-plaintext.js` 回归。
- [x] **P0-3c Windows Frida `iis-plaintext.js` 泄漏 `known === true` 条目致 512 次断连后永久停采**：`scripts/windows/iis-plaintext.js`
  - 修复：失败的流式发送（`status !== 0`）无论 `flags & 2` 均释放条目；`flush()` 增加 `known` 条目 60s 活跃超时回收；满 512 条时 `evictOldestRequest()` 淘汰最久未活跃条目并记录缺口；已加 `test-iis-plaintext.js` 回归。
- [x] **P0-3d `Connection: close` / HTTP/1.0 超长响应未排空导致帧错位与伪造垃圾事务**：`internal/replay/http.go`
  - 修复：改为 `io.Copy(io.Discard, ...)` 计数，对 `resp.Close`/101/截断串行帧或关闭定界响应保存后立即 `return`，对 keep-alive 固定长度超限响应显式排空剩余正文；已加 `TestCloseDelimitedOversizedResponseDoesNotFabricateRequest`。
- [x] **P0-3e PCAP 还原退休 TCP 连接未清理 `pending`/`requestMethods`/`responses`/`h2`**：`internal/replay/packets.go`
  - 修复：`streamGeneration.cleanup()` 在 `retired && workers == 0` 时以 `atomic.Bool` 保证单次调用 `p.invalidate(g.key, "connection_closed")` + `p.forgetHTTP1Pairing(g.key)`，并将单向退休代次回收阈值降至 `max(512, 2*len)`；已加 `TestRetiredTCPGenerationsDoNotExhaustPairingLimit`（2,200 连接回归）。
- [x] **P0-3f 全端口模式下 TLS HTTP/2 请求/响应方向反转**：`internal/replay/tls_frames.go`、`internal/replay/tls_pending.go`
  - 修复：检测到 `PRI * HTTP/2.0` 前言时精确记录本方向与对端方向的请求/响应角色；启发回退仅在 `!capturesAllPorts() && port > 0` 时反相；已加 `TestTLSHTTP2AllPortsModeReconstructsRequestAndResponse`。
- [x] **P0-3g 离线 Webhook 超过 128 条即丢弃 + 5 秒硬截断 + SSRF 特殊段遗漏**：`cmd/traffic-console/webhook.go`、`cmd/traffic-console/analyze.go`
  - 修复：新增 `newAlertWebhookContext`、`send(ctx, payload)` 阻塞背压投递、`drain(ctx)` 跟随调用方上下文排空、429/503 `Retry-After` 解析，以及 `::/8`、`2002::/16`、`2001::/32`、`fec0::/10`、`100::/64`、`2001:db8::/32`、`198.18.0.0/15`、`240.0.0.0/4` 等 IANA 特殊段拦截；已加 `TestWebhookOfflineSendDrainsAbove128AndBlocksSpecialRanges`（200 条零丢弃回归）。
- [x] **P0-3h >4 KiB 请求头绕过宽松解析与 gzip 解压 + 内置规则明显绕过**：`internal/session/body.go`、`internal/replay/tls_frames.go`、`cmd/traffic-console/rules.go`、`cmd/traffic-console/analyze.go`、`internal/replay/index_writer.go`
  - 修复：请求检测与解码统一改用 `session.ParseRequest`；新增 `session.DecodeContentEncoding` 支持 `gzip`/`x-gzip`/`deflate`（zlib 及原始 RFC 1951）与多值头；升级 `WEBSHELL-UPLOAD-001`（v2 跨行 + `.pht`/`.phar`）与 `SQLI-001`（v2 支持 `/*...*/` 内联注释），并同步升级 `analysisEngineVersion = 8`、`replay.Version = 2`；已加 `TestDecodedBodyLargeMalformedHeadersAndEncodings` 与 `TestDetectionLargeMalformedHeadersAndRuleEvasions`。

---

## P1：高收益性能优化

### P1-1. 采集端热路径与背压（`cmd/traffic`）
- [ ] **解除 `eventRecorder.mu` 持锁同步写 `gaps.jsonl`**：`cmd/traffic/recorder.go:178`、`cmd/traffic/evidence_writer.go:393-576`、`cmd/traffic/integrity.go:51-57`
- [ ] **修复 `evidenceWriter.run()` 额度延迟释放导致的 strict 误停与 drop 100ms 丢弃空窗**：`cmd/traffic/evidence_writer.go:345, 439, 658-709`
- [ ] **Unix `libpcap` 改用 `ZeroCopyReadPacketData()` + 池化批处理**：`cmd/traffic/packets.go:421`、`cmd/traffic/pcap_live.go:12-17`
- [ ] **Linux Preload 消除每事件 `/proc/<pid>/stat`、`SetReadDeadline`、`ParseSocketControlMessage` 分配与全局 `Store.mu` 锁**：`cmd/traffic/preload_linux.go:245-368`
- [ ] **Windows IIS 探针缓存 Frida 目标身份，消除 3× `json.Unmarshal` 与 2× base64 解码**：`cmd/traffic/iis_windows.go:161-279`
- [ ] **`eventRecorder` `drop` 模式跳过无拥塞双锁 + `marshalRawEventLine` 单次构建**：`cmd/traffic/recorder.go:68-74, 151-222`
- [ ] **降低 `services.go` 全量 `/proc/net/tcp` 与 FD 扫描频率、去掉 `kernelScopeFile` 5 Hz 空轮询、缓存 `groupFor` 与 Windows `iphlpapi.dll`/Frida 检查**：`cmd/traffic/services.go:108-479`、`cmd/traffic/kernel_scope.go:142`、`cmd/traffic/services_windows.go:67-143`、`cmd/traffic/preflight.go:223`
- [ ] **按 `--collector-memory-mib` 与核数动态缩放 eCapture `--mapsize` 及全部内部队列/PCAP 缓冲**（避免 16–32 核主机在 256 MiB cgroup 中 OOM），修复 WinDivert 部分丢弃时 512 KiB slab 钉住问题：`cmd/traffic/tls.go:183`、`cmd/traffic/windivert_batch.go:111`、`cmd/traffic/config.go:40-46`
- [ ] **用原子写入字节计数替代每秒 `filepath.Walk` 磁盘预算检查**，计入在途队列字节防止高吞吐穿透 `--disk-limit-mib`：`cmd/traffic/main.go:501, 673-706`

### P1-2. 离线还原引擎（`internal/replay` + `internal/packetio`）
- [ ] **`http.go` 用 `io.Copy(io.Discard, ...)` 替代丢弃式 `io.ReadAll`**：`internal/replay/http.go:129, 230`
- [ ] **消除 TLS `data` 事件 $O(E \times C)$ 双重全表扫描与分片大消息/chunked $O(M^2)$ 重解析**：`internal/replay/build.go:296`、`internal/replay/tls_pending.go:81-85`、`internal/replay/tls_frames.go:184-268`
- [ ] **将 SQLite 刷盘移出 `p.mu`/`c.mu`/`p.h2mu` 持锁区，将全局 `requestReady` 惊群改为按连接 waiter（支持取消）**：`internal/replay/http.go:301, 375-398`、`internal/replay/request_cache.go:90`、`internal/replay/http2.go:136`、`internal/replay/integrity.go:31-96`
- [ ] **消除 HTTP/2（2–5×）与 IIS（3×）离线 SQLite 覆写放大**：`internal/replay/http2.go:438-443`、`internal/replay/iis.go:138-184`
- [ ] **放大离线 `index_writer` 批次（64 -> 4096）并懒准备 `indexRead`/`indexUpdate`，存储失败立即取消 replay**：`internal/replay/index_writer.go:58-240`、`internal/replay/build.go:64-113`
- [ ] **修复 `tls_frames.go` 与 `http2.go` 切片尾部钉住大 backing array（~1.2 GiB / 512 MiB 绕过预算）及 gzip + PCAPNG 未知块放大炸弹**：`internal/replay/tls_frames.go:215, 268`、`internal/replay/http2.go:218, 450`、`internal/packetio/pcap.go:33-39`、`internal/packetio/pcapng.go:161-179`
- [ ] **PCAP 读路径 256 KiB 缓冲 + ZeroCopy、非 TCP 跳过二次解码、`ReadRequest` 去 `bytes.Clone`、`resolveClient` 避免排空 256 KiB 正文、TLS `DecodeRawEvent` 加速、SYN 泛洪优先淘汰未启动方向**：`internal/packetio/pcap.go`、`internal/replay/packet_decoder.go`、`internal/session/httpmsg.go`、`internal/replay/proxy.go`、`internal/replay/packets.go`

### P1-3. 存储、规则引擎与 SQLite 查询（`cmd/traffic-console`）
- [ ] **拆分只读重建库 `reconstruction-*.sqlite` 与薄分析库 `analysis-*.sqlite`，并对 `request_raw`/`response_raw` 做按需压缩**（消除改规则复制 4 GiB BLOB 及 2–3× 磁盘占用），Engine 7 停止写入死表 `results`：`cmd/traffic-console/analyze.go:355, 511-585`、`internal/replay/index_writer.go:20, 122`
- [ ] **CLI `requests`/`events` 查询下推到 `entries`**，避免 base64 编解码后丢弃正文：`cmd/traffic-console/main.go:268-315`
- [ ] **`entries` 增加 `client_host`/`is_static`、覆盖索引与归一化 `entry_alerts` 表，构建末执行 `ANALYZE`**；为 `loadTUISummary` Query 4 补 `AND entries.severity=3`；支持 `-tags fts5` trigram 关键词索引与键集分页替代 `OFFSET`：`cmd/traffic-console/entries.go`、`cmd/traffic-console/tui_store.go`、`cmd/traffic-console/web_summary.go`
- [ ] **只读连接配置 `temp_store=MEMORY`/`cache_size`/`mmap_size`，单线程调用方使用 `conns=1`，缓存 `storeRevision` 与单飞 `storeCache.acquire`**：`internal/index/connector.go:23-73`、`cmd/traffic-console/store.go`、`cmd/traffic-console/web.go:265-369`
- [ ] **修复 `CMD-001`（`5*7=35 > 32`）与 `XSS-001` 预筛选退化、`decodePercent` 零分配懒扫描、`SCAN-001` 改用 `uint64` 路径哈希+侵入式堆避免钉住长 query 与全堆重建**：`cmd/traffic-console/rule_prefilter.go:198, 250`、`cmd/traffic-console/rules.go:399-618`
- [ ] **导出消除重复开库、3× base64 往返与逐包 `gopacket.NewPacket` 分配，PCAP 段改二分查找 + 越界提前 `break`**：`cmd/traffic-console/export.go:78-115, 254-304, 426-468`
- [ ] **清理崩溃遗留 `.analysis-build-*.sqlite`（文件锁探测替代 24h 滞留）及目录 `fsync`**：`cmd/traffic-console/analysis_publish.go:129-275`

### P1-4. TUI & Web 响应性能
- [ ] **TUI 复用带 revision 校验的单 SQLite 连接**（消除每 1s tick/按键开关 5 连接）、跳过非列表页的 100 行查询、为概览/时间线增加完成态缓存与 `sessionBrowser` `discoveryCache`：`cmd/traffic-console/tui.go:235-265`、`cmd/traffic-console/tui_overview.go:42-84`、`cmd/traffic-console/browser.go:406`
- [ ] **TUI Decoder 探测窗口对齐 4 KiB 并缓存结果，限制纯文本预览长度，缓存 `zones`/`paramGroups`/`timelineColumns`**：`cmd/traffic-console/tui_decoder.go:115-250, 561-645`、`cmd/traffic-console/tui_mouse.go`、`cmd/traffic-console/tui_params.go`
- [ ] **Web 限制详情返回预览上限、释放 `state.decoder`/会话缓存内存泄漏、加 `AbortController`、避免无效 `sid` 清空 `discoveryCache`、精简 `handleAnalysisStatus` 历史负载**：`cmd/traffic-console/web.go:491, 754-771`、`cmd/traffic-console/web/app.js`、`cmd/traffic-console/web/decoder.js`、`cmd/traffic-console/web_analysis.go:111-119`

---

## P2：探针健壮性、平台边界与前后端一致性

- [ ] **`traffic_openssl.c`**：修复 `report_loss()` 误递增全局 `metadata_epoch` 导致全进程健康连接重建 `generation`（L617, L785）；修复 `fork()` 未锁 `wait_mutex` / 未重置 `initialize_once` / 子进程继承 `connections[][]`；消除空闲 worker 100 Hz 唤醒；补充 `SSL_up_ref`/`SSL_get_wfd`/`SSL_set_bio`/`*_ex` NULL out-param 与 `"sequence"` 字段。
- [ ] **`java-agent`**：用读写锁彻底闭合 `end()`/`enqueue()` 与 `resetQueue()` 断开竞争；添加 `AgentBuilder.Listener` 暴露字节码增强失败；修复 JDK 8–13 IPv6 `local` 格式、`System.nanoTime()` 溢出口误判、未放宽的 3s `SoTimeout`、`ThreadLocal` 滞留；拓展 NIO2/Jetty/Netty/Undertow 覆盖。
- [ ] **Windows 探针与采集器**：`iis-plaintext.js` 改 `readByteArray` 容错非 UTF-8 攻击载荷、`recoverReceive` 校验 `Process.findRangeByAddress()`、`USHORT` 掩码 `& 0xffff`；`probe-iis.py` `finish()` 加超时并并发排空 1024 槽队列；`openssl-plaintext.js` 补 `SSL_free` 钩子与 O(1) `closesocket` 索引、`onLeave` 延迟查连接；WinDivert 定期重采 QPC 锚点、检查 `WinDivertSetParam`、Job Object 加 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`；`GetExtendedTcpTable` 支持 `ERROR_INSUFFICIENT_BUFFER` 重试。
- [ ] **Linux 采集器生命周期与平台**：关闭 `consumeTLSProbe` 排空看门狗于 `proc.reap()` 之前；等旧 `probeGroup` 退出后再启动新 eCapture；修复混合 cgroup v1+v2 回退与共挂载目录 `EEXIST`；固定 `--netns-pid` fd 并限定服务发现范围；`captureJava` 附加前校验 `processIdentity` 并主动发停止字节 `2`；`Store.report()` 不吞错并 `fsync`；`queue_guard_linux.go` 就绪读加超时及长 `TMPDIR` 回退；`libpcap` 停止时排空内核环并按行缓冲 `probeLog`；拒绝重复 Linux `--interfaces`。
- [ ] **离线还原边界**：统一 `session.HeaderBlockLength` 处理 `\n\r\n` 与 LF-only 报文；修复 `304` 响应排空、`renderHTTP2` 剔除 `transfer-encoding` 并补 `Host`、`GoAwayFrame` 校验非空请求头、`invalidatePrefix` 关闭 `p.h2`、`streamFactory` `f.parsing` 泄漏与时间戳非单调保护、片段 ID 加 `serial`、修复双层 gzip PCAP link 类型错误。
- [ ] **eCapture 补丁**：移除 `connection-cache.patch` `Decode()` 中的 `time.Sleep(1ms)`、改用 `BPF_CORE_READ` 并检查 `fd < table->max_fds`；`kernel-scope.patch` 关闭前等待 `watchTrafficScope`。
- [ ] **Web 安全加固与前后端一致 Bug**：
  - `POST /api/rules/test` 加并发信号量与超时、按端点收紧 `decodeWebJSON` body 上限。
  - 修复 `TRAFFIC_WEB_TOKEN` 含 `+`/`/`/`=` 字符时 `#token=` 留在地址栏与历史记录的问题；为回环绑定加 `Host` 校验（防 DNS rebinding）、`http.NewCrossOriginProtection()`、`Content-Type: application/json` 校验及 `401` 限频；修正 gzip 强 ETag。
  - 修复 `web/app.js:92` `stripPort` 破坏 IPv6；Web 详情高亮响应告警（`decoder.js:366`）；修复 `web_rule_tools.go:39` `max(severity)` 字典序 bug；Web/TUI 合并 HTTP/2 多条 `Cookie` 头；TUI 补齐 `interrupted`/`starting` 状态并过滤 `CoverageWarning`；TUI 退出等待分析清理协程、导出响应取消、限制 OSC 52 剪贴板长度与 UTF-8 安全截断；Web 解码撤销同步 hex 模式、补齐 `1xx` 与 `decode=4`、查询参数表格。

---

## P3：工程质量、CI 与仓库卫生

- [ ] **CI 安全与测试基线**：`native/openssl-preload` 接入 ASan/UBSan + TSan（复用 `TRAFFIC_TEST_SKIP_FORK=1`）；新增 `govulncheck`、`golangci-lint`、Python `ruff`、Shell `shellcheck`、JDK 8 测试与 CI 短时 Fuzz（现有 2 个 target + 新增 HTTP/1.1、HTTP/2、PCAPNG fuzz）。
- [ ] **供应链与可复现构建**：`build-portable-linux.sh` 固定 `manylinux2014` `@sha256` 摘要；GitHub Actions 固定 Commit SHA；`package-release.py` 规范 tar/zip 排序/mtime/uid；`build-openssl-preload.sh` 增加 `-fstack-protector-strong -D_FORTIFY_SOURCE=2`；修正 `release.yml` 陈旧默认版本与 `if: always()` 上传失败产物、修正 `scripts/windows/build.ps1` 输出路径。
- [ ] **代码去重与模块拆分**：抽取 Web/TUI 共享状态、筛选、Host 剥离与缓存模块；`web/` 拆分为原生 ES Modules；`tuiModel` 拆分为子状态结构；合并重复的 11 个 eCapture 补丁应用脚本。
- [ ] **仓库卫生**：清理 13 张未引用的 PNG（约 3.36 MB）与 `docs/tui-design.html`；更新 `OPTIMIZATION.md`/`VALIDATION.md` 滞后的“未发布”标注并脱敏实验室 IP；`.gitignore` 增加 `/exports/`。
