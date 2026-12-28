# 上游 RTSDK 2.4.1.L2 增量核对与同步（2026-12-24）

## 基线与结论

- 本仓原对照基线：`Refinitiv/Real-Time-SDK @ 7d219a600`（2026-09-16，RTSDK 2.4.1.L1 / ETA C 3.10.1.0 / zlib 1.3.2）。
- 上游当前 HEAD：`54722c8350a6e4a32fb270ca053931a4a2cd481e`（2026-12-01，RTSDK 2.4.1.L2 / ETA C 3.10.1.1 / Curl 8.23.0 / zlib 1.4）。
- 区间：`7d219a600...54722c8350a6`，**44 个 commit / 300 个文件变更**。
- 结论：L2 是**维护版**（官方 CHANGELOG 原文：*maintenance release … memory-safety, reliability and input-validation*），
  **没有新增适用于本仓「纯 Go RIPC-over-TCP + RWF/OMM 消费子集」的线上协议特性**；
  真正需要同步的是输入验证/越界防护与基线版本标注。

## 已同步项（含门禁）

| 上游项 | 原版改动 | 本仓同步 |
|---|---|---|
| **RTSDK-9363** `Cpp-C/Eta/Impl/Codec/rsslRmtes.c` | `controlParse` 补 `iIter >= endPtr` / `iIter == endPtr`、stride-2 改 `(inIter+1) < endInput`、`ApplyToCache` 补 `inBufPos < inBuffer->length` 与溢出安全的 `cacheBufPos/allocatedLength - numCount` 判定 | `rmtes/rmtes_test.go` 新增 `TestUpstreamRTSDK9363BoundsVectors`（10 组上游补丁向量）；发现并修复真实缺口：`rmtes/rmtes.go` `ApplyToCache` 原无展开缓存上限，`ESC [ 4294967295 b` 触发 4GiB 分配 OOM，现按 `applyCacheLimit`（16×输入+4KiB）+ 溢出安全判定 fail-closed，对齐 C 的 `BUFFER_TOO_SMALL`；`rmtes/mutation_check.sh` 扩到 4/4 变异转红 |
| **RTSDK-11199** `Cpp-C/Eta/Impl/Converter/jsonToRwfBase.C` | 读 `msgKey.nameType` 前检查 `RSSL_MKF_HAS_NAME_TYPE` | `rwf/upstream_sync_test.go` 新增 `TestUpstreamRTSDK11199KeyNameTypeGuard`（5 组最小 key 向量，锁住 `decodeKey` 的 `HAS_NAME`→`HAS_NAME_TYPE` 两级守卫与长度自校验） |
| **RTSDK-11250 / 11144 / 11149** | 版本 2.4.1.L2 / ETA C 3.10.1.1、zlib 1.4、binary pack、字典 26.81、CHANGELOG | `README.md` 基线与依赖标注更新到 `54722c8350a6`；本仓不打包任何 LSEG 二进制/字典/头文件，依赖仅 Go 标准库 |

## 逐项范围判定（44 commits 全量）

### 适用于本仓协议子集、但现有实现已等价（只补负例锁）
- `9e5748e3` RTSDK-9363 RMTES（见上）
- `b123ac25` RTSDK-11111 `\uXXXX` 处理、`3361601e` RTSDK-11199 `HAS_NAME_TYPE` 守卫：本仓无 JSON 转换器包；RWF key 解码侧已守卫（见上）
- `af3fa2ca` RTSDK-11094 容器超原缓冲区编码 / 预编码数组项：本仓 `rwf/encode` 只编码 login/item request 与 CLOSE，不含数组/容器编码器
- `0258066d` RTSDK-11193 / `896fe4d0` RTSDK-11200 / `afe94853` RTSDK-11161 编译告警与测试构建：纯 C/C++ 构建面
- `f400e9a6` RTSDK-11147 版权头、`7b82c60d` RTSDK-11070 Doxygen、`8883456e` RTSDK-11100 Curl 8.23.0、`05...` 等文档/发布自动化

### 明确超出本仓范围（未移植，不登记为缺陷）
- **Watchlist / Reactor / EMA 状态机**：`2aed7bf` RTSDK-11116、`ca8be63` RTSDK-11064、`1ec5dc7` RTSDK-11095、`e80f28c2` RTSDK-11127、`ebaf727` RTSDK-10830、`f7c741c2` RTSDK-11105、`9bf0f4c5`/`aacc26a7` RTSDK-10359/11226、`c9c4de4c` RTSDK-10648、`9f7fc1da` RTSDK-11173、`d2876312` RTSDK-11106、`9a1077f8` RTSDK-11144、`2b617b04`/`98331ba1` RTSDK-11149。本仓 `omm` 是单连接消费状态机，无 ServiceList 迁移、WarmStandby、View、TunnelStream 或 Java EMA，故不涉及。
- **服务端/传输层选项**：`daed8be` RTSDK-11117（`enforceMatchingConnType` / `encryptedProtocol`）、`82039f3` RTSDK-11112 ConnectNAK 错误文本增强、`b43fbe93`/`b59b1438` RTSDK-10581/10570 WebSocket URL query params、`89ca917a` RTSDK-11227 LDP 测试。本仓 `ripc` 仅客户端 TCP、无 WebSocket/HTTP/TLS/服务端。
- **内存分配器/指针生命周期（C 独有）**：`msgs.c` RTSDK-11101 `rsslCopyMsgInLine` 校验调用方缓冲（Go slice 不可原地拷贝）、`mapDecoder.c`/`seriesDecoder.c`/`vectorDecoder.c` 池化解码器输出复位（Go 每次 new 解码结构）、`primitiveEncoders.c` NULL+0 MemCopy、`setDictionary.c` 回滚状态、`rsslImpl.c`/`ripcutils.c`/`rwsutils.c`/`rsslSocketTransportImpl.c` 的 `_rsslMalloc` / double-free / SIGPIPE 修复、`rsslRDMDirectoryMsg.c` 空 capabilitiesList memcpy、`wlServiceCache.c` 空 qosList。
- **测试/构建/发布**：`fb81c00` RTSDK-10888、`06be7d1a` RTSDK-11117 QATools、`5675508c` RTSDK-10359、`8716190d` RTSDK-11144、`708e73b6` RTSDK-11150、`42d0e516`/`54722c83` RTSDK-11250、`9ecd6ffd` RTSDK-11066、`06ca1b2a`/`798b8059` semgrep/merge、`394068e2` merge。

## 门禁

`bash scripts/check-upstream-sync.sh`（要求 `go` 在 PATH，如 `export PATH=/usr/local/go/bin:$PATH`）：
1. 基线引用钉死为上游 `54722c8350a6`；
2. `CGO_ENABLED=0 go build ./...`、`go vet ./...`、`go test -count=1 ./...`；
3. `bash rmtes/mutation_check.sh`（4/4 变异转红）；
4. `rwf` 的 RTSDK-11199 负例变异自检（去掉 `HAS_NAME` 守卫后必须转红）。

## 2026-12-28 翻译一致性修复与真实 C / ADS 对拍

对照 `54722c8350a6` 全量复审，修复以下 **6 类真实翻译偏差**（RIPC 层含 6 项协议不变量），并先建可证伪门禁（旧实现全红）再改实现（全绿）：

| 层 | 偏差 | 修复 |
|---|---|---|
| `rwf/message.go:84-146` | STATUS / GENERIC / POST / ACK 四类消息 flags 常量与 `rssl*Msg.h` 不符；POST 虚构 `PostHasPostUserInfo` | 按 C 头文件逐条订正；`rwf/parity_c_test.go` 同套错误向量同步订正 |
| `rwf/dict.go:115-123` | `ENUMERATED … ( n ) ENUM` 行取到 `"("`，官方字典 2167 行 ENUM 字段被丢弃 | 取末列 RWF LEN 的倒数第 2 列作 RWF 类型 |
| `ripc/ripc.go` | `IPC_COMP_FRAG` 两帧压缩丢失首帧头（PACKING/FRAG）；v14 key exchange 缺 `encLen`/缺段未校验、降级未 fail-closed；未压缩帧缺 `IPC_DATA` 完整性位；帧长未按协商 `maxMsgSize` 截断；v10–12 多发组件版本段、NAK 长度/hname 截断 | 保存首帧头 `compHdr` 并在解压后按首帧语义分发；v14→v13 降级按 C `ipcSendClientKey:6113` 返回 `ErrProtocol`；全部改为 C 口径 fail-closed |
| `omm/run.go:130-152` | 登录 `OPEN/SUSPECT` refresh 与任何 login STATUS 均断线重连 | 对齐 `LoginCallbackClient.cpp:783,791,1037`：仅 `streamState != OPEN` 致命 |
| `directory/directory.go:131-133` | 空目录 `NO_DATA` 被判错误 | 对齐 `DirectoryServiceStore.cpp:1984-2002` 视为空 service 成功 |
| `rmtes/rmtes.go:570,577` | ESC `% 0` / 通用 ESC 缓存余量少 1 字节 | 对齐 `rsslRmtes.c:1301,1321` 的 `>3` / `>2` |

**独立第二遍复审追加修复**（3×P2 + 6×P3）：
- `ripc` v14 connack 不再按 `b[19]` fail-open 放宽，缺 key exchange 段 / `encLen!=24` / v14→v13 降级一律 `ErrProtocol`（对齐 `ipcWaitAck:7468` + `ipcSendClientKey:6113`）；`CONN_VERSION_12` 及以下 fragId 切 1 字节；连续 `COMP_FRAG` 覆盖暂存缓冲且保留首帧头；黄金 hex 门禁先断言 4 类帧编码成功数防 0 命中假通过。
- `omm` 无 state 的 login STATUS 改非致命（C `HAS_STATE` 才判）；`directory` 0 字节 MAP body 同按空目录成功；`rwf/dict.go` 补齐 ARRAY/VECTOR/SERIES/MAP/ELEMENT_LIST/FIELD_LIST 容器类型映射；`rmtes/mutation_check.sh` 改 `-mod=readonly`；`rmtes` 生成注释基线订正到 `54722c8350a6`。

**门禁与证据**：
- 新增 C oracle `docs/reference/eta-rwf-flags-oracle.c`（真实 `librssl.so` `rsslEncodeMsg`）生成 STATUS/GENERIC/POST/ACK 黄金 hex；
  `scripts/check-translation-parity.sh` 编译 C oracle → 核对 C 常量与黄金 hex → 用完整上游 `RDMFieldDictionary` 跑 go build/vet/test → 4/4 RMTES 变异 + STATUS 标志位变异自检，全 PASS。
- **官方库 1:1 差分对拍**：构建官方 RTSDK C 2.4.1.L2（`VERSION eta3.10.1.1`）真实 `librssl.so`，
  新增 `docs/reference/eta-official-parity-oracle.c` + `examples/parity-probe` + `rwf/canonical.go`，
  官方 C `rsslEncodeMsg` 逐类逐标志生成 **70 条消息向量**（8 类消息 × 解码相关 flags、key/serviceId 边界、state/qos/postUser/reqKey/partNum/rights）、
  官方 C 原语解码 **236 条向量**（REAL 全 hint 0..35、UInt/Int/Enum/Date/Time/DateTime/Buffer 全长度与 blank 哨兵），
  Go 解码输出逐字段 diff 全等（`scripts/check-official-rtsdk.sh`，黄金语料固化在 `rwf/testdata/official_parity_*.txt|tsv`）。
- 真实 ADS 联调（隧道 `[LOCAL_TUNNEL] → [ADS_HOST]:[ADS_PORT]`，user `[DACS_USER]`，service `MC`，serviceId=359，`XAG=`/`XAU=`）：
  `Login accepted by host [ADS_HOSTNAME]`，15s 内 2 REFRESH + 398 UPDATE；
  抓取 12 条真实行情帧逐帧喂给真实 `librssl.so` 解码 oracle，BID/ASK/TIMACT **12/12 一致**，
  DSPLY_NAME/ACTIV_DATE/QUOTIM_MS 亦逐项一致。
