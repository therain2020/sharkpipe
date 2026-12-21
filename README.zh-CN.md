# sharkpipe — 面向 AI Agent 的纯 Rust 抓包分析器（Wireshark 子集重写）

[English](README.md) | **简体中文**

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-therain2020-sharkpipe-8cfad619/badge.svg)](https://www.tensorblock.co/mcp/servers/github-therain2020-sharkpipe-8cfad619)

**AI 原生的无头数据包分析器 —— 用纯 Rust 重写的 Wireshark 子集，专为 AI Agent 设计。** 单个自包含可执行文件，4 个 MCP 工具，兼容 Wireshark 的显示过滤器与字段名，带字节级证据的确定性 findings，以及一个真正能强制执行的 token 预算。运行时零依赖：不需要 Wireshark，不需要 tshark，不需要 Python。

在线体验（WebAssembly，文件不会离开你的浏览器）：<https://therain2020.github.io/sharkpipe/>

**它解决的痛点：** Agent 问"这个抓包文件里有什么"时，不应该去读 `tshark -V` 的完整文本输出。在 Windows 11 + tshark 5.0.1 上的实测（token 估算 = 字符数 / 4，两边同一口径）：

- 101 帧的 `demo.pcapng`：`tshark -V` → **424,064 字符 ≈ 10.6 万 token**，约 310 ms；`sharkpipe summary` → **677 字符 ≈ 169 token**（**小 626 倍**），约 16 ms（快约 20 倍）。
- 10,050 帧的 `bench/bench.pcapng`：`tshark -V` → 42,194,073 字符；`sharkpipe summary` → 454 字符（**小约 9.3 万倍**）。

（两个样例抓包都是仓库内附带的合成数据，可复现；真实抓包结果会不同。）

## 30 秒上手

**1 — 浏览器 playground。** 打开 <https://therain2020.github.io/sharkpipe/>，拖入任意 `.pcap` / `.pcapng`（或点 **Try demo.pcapng**）。分析器是运行在标签页里的 WebAssembly，**不上传任何数据**。可以直接写管道脚本，或选择预设（Summary、DNS 清单、TLS SNI + JA3、HTTP 凭据、Findings + 证据、时间线、Endpoints、Conversations）。

**2 — 命令行。** 不用克隆仓库，不用装工具链：

```bash
npx @sharkpipe/cli summary demo.pcapng
```

或者安装一次（`npm i -g @sharkpipe/cli`）、解压预编译发布包，或从源码构建：

```powershell
cargo build --release
.\target\release\sharkpipe.exe summary demo.pcapng
```

真实输出（`demo.pcapng`）：

```text
summary: 101 frames | 9.3 KB | 0.344s | 18 streams | 7 findings
protocols: frame 101, eth 101, ip 93, tcp 53, udp 28, data 20, dns 16, icmp 12
findings:
  [medium] tcp_zero_window: TCP zero window advertised (frames 9,35,60,85)
  [low] http_basic_auth: HTTP Basic authorization header in cleartext (frames 7,33,58,83)
  [low] tcp_retransmission: TCP retransmission detected (frames 8,34,59,84)
  [info] dns_nxdomain: DNS NXDOMAIN responses (frames 16,42,67,92)
  [info] http_cleartext: Unencrypted HTTP traffic (frames 7,10,33,36,58,61,83,86)
  [info] icmp_unreachable: ICMP destination unreachable (frames 23,49,74,99)
  [info] tcp_rst: TCP connection reset (RST) (frames 26)
```

```powershell
# 提一个问题：Wireshark 风格显示过滤器 + 字段投影
@'
open("demo.pcapng") | filter("tls.handshake.type == 1") | select(frame, ip.src, tls.handshake.extensions_server_name, tls.handshake.ja3)
'@ | .\target\release\sharkpipe.exe eval --stdin
```

> Windows PowerShell 5.1 会破坏通过 `-e` 传入的内嵌双引号，请按上面这样用 `--stdin` 管道传入脚本。bash 或 PowerShell 7 下可以直接 `sharkpipe eval -e '<脚本>'`。

**3 — MCP 服务器。** 一条命令，无需安装：

```bash
npx @sharkpipe/cli mcp
```

或者让任意 MCP 客户端指向这个包：

```json
{
  "mcpServers": {
    "sharkpipe": {
      "command": "npx",
      "args": ["-y", "@sharkpipe/cli", "mcp"]
    }
  }
}
```

Claude Code：`claude mcp add sharkpipe -- npx -y @sharkpipe/cli mcp`。本地二进制可用 `sharkpipe mcp --print-config` 打印配置块；仓库里的 `SKILL.md` 还可作为 Claude Code skill 安装（放到 `~/.claude/skills/sharkpipe/SKILL.md` 或项目内 `.claude/skills/sharkpipe/SKILL.md`）。

下一步：`sharkpipe inspect` 列出文档主题，`sharkpipe inspect recipes` 有 10 个现成分析脚本，`sharkpipe inspect limits` 记录包括 token 预算在内的所有上限。

## 核心能力（v0.6.1）

完整协议列表：`sharkpipe inspect protocols`；每个协议的字段：`sharkpipe inspect fields:<proto>`。

| 领域 | 能力 |
|---|---|
| 抓包格式 | pcap + pcapng 读取（大小端、纳秒时间戳、多 section）、pcapng 写出；导出选区为 pcapng 切片 / stream / JSON / CSV / findings |
| L2–L4 与重组 | Ethernet、VLAN（多层）、ARP、IPv4、IPv6（含扩展头链）、TCP、UDP、ICMP、ICMPv6；IPv4/IPv6 分片重组；TCP 流重组（重传 / 乱序 / 空洞）+ `follow` |
| 应用层协议 | DNS/mDNS（含 DNS over TCP）、DHCP、DHCPv6、NTP、HTTP/1.x、HTTP/2（HPACK + Huffman）、WebSocket、MQTT 3.1.1、SMTP、SSH banner、FTP、SIP、RTP、LDAP、Kerberos、SMB2、PostgreSQL、MySQL、Redis RESP、RADIUS、SNMP v1/v2c/v3、WireGuard、DTLS、TLS（记录层、SNI/ALPN/JA3、X.509 证书）、QUIC v1/v2、HTTP/3 + QPACK、gRPC + protobuf（含 gzip 压缩消息）、CoAP（内置 DDL schema） |
| TLS 解密 | SSLKEYLOGFILE：TLS 1.2 AEAD / TLS 1.3（`--keylog`、`open(keylog=...)`）；TLS 1.0–1.2 CBC；RSA 密钥交换 + PEM 私钥（`--key`、`open(key=...)`）；密码学原语全部零依赖自实现 |
| 显示过滤器 | Wireshark dfilter 子集：逻辑/比较运算符、位掩码、切片 `[i]`/`[a:b]`、`in {80 443 8000..8080}`、`len()/upper()/lower()`、正则 `~`、`contains`；与 Wireshark 同名同义的字段；未知字段提示 `did you mean ip.src?` |
| 自定义协议 | JSON schema / DDL v2（`if`、`switch`、`length_from`/`count_from`、`enum_map`、`bits`、`block` 等）；ASN.1 子集 + 通用 BER 解码器（`inspect asn1`） |
| Findings 与证据 | 16 种确定性 findings（引用帧号）+ 字节级证据；`show(frame, ranges=true, raw=true)`；`stats()`、`endpoints()`、`timeline()`、`conversations()`、`diff()`、`annotate()`；`tcp.analysis.*`；名称/作用域/厂商/服务解析 |
| Agent 接口 | MCP 服务器（4 个工具：`eval`/`inspect`/`tx`/`export`，schema 2,368 / 2,800 字符）、`eval` 带 `structuredContent`、`inspect` 渐进式文档主题 + `recipes`、`tx` 检查点、`--json`、**token 预算**（`--max-tokens N`、DSL `budget(n)`） |
| CI 门禁 | `summary --format text\|json\|sarif`、`--fail-on-severity`、`--fail-on`、退出码 0/2/1、SARIF 2.1.0（16 条规则）、GitHub Action `action.yml` |
| 浏览器（wasm） | `sharkpipe-wasm` crate（C ABI + ES 模块胶水），playground 纯静态页、无 CDN、无第三方请求，wasm 约 1.33 MiB |
| 分发 | npm `@sharkpipe/cli`（平台包 win32-x64 / linux-x64 / darwin-x64 / darwin-arm64）、5 个发布归档 + `SHA256SUMS.txt`、`cargo install`、官方 MCP Registry `io.github.therain2020/sharkpipe` |
| 实时抓包与 tshark 桥接 | `sharkpipe live`（经 Npcap，BPF 过滤、轮转、环形缓冲）、`open(tshark=true)` 未知协议字段补全、`sharkpipe tshark -r FILE` 兼容子命令、`tools/tshark_diff.ps1` 差分测试（tshark 5.0.1，1867 项检查） |

**还没有的：** GUI、200+ 抓包格式、完整 1,700+ 协议覆盖（故意只做一个子集，约 40 层协议）、Lua 插件、DHE 套件。遇到未覆盖的协议会落到 `data` 层；装了 `tshark` 时可以 `open(path, tshark=true)` 桥接。

## 和其他工具比

- **为什么不直接用 tshark？** 整包概览/调查类问题 sharkpipe 小 2–5 个数量级、快约 15–20 倍，输出结构化、可引用帧号、可 diff；一次性窄查询（`-T fields`）两者输出同样大小。它是对 Wireshark 的**子集**，不是替代品——需要长尾协议时保留 tshark。
- **和 wrapper 式 Wireshark MCP 服务器比**（如 [bx33661/Wireshark-MCP](https://github.com/bx33661/Wireshark-MCP)、[weirdmachine64/SharkMCP](https://github.com/weirdmachine64/SharkMCP)、[tuliperis/SharkMCP](https://github.com/tuliperis/SharkMCP)）：它们要求本机已装 Wireshark，每次查询起子进程；sharkpipe 零安装（浏览器 / npx），有强制 token 预算、确定性输出和 SARIF CI 门禁。注意 wrapper 的安全性取决于它调的底层工具（例如 Wireshark-MCP ≤ 1.1.5 曾有 CVE-2026-43901：未设置 `WIRESHARK_MCP_ALLOWED_DIRS` 时，构造的 pcap 可诱导 agent 向捕获目录外写文件；1.1.6 已修复）。
- 更详细的对照表与实测数据见英文 README 的 [Why not just tshark?](README.md#why-not-just-tshark) 与 [Compared with wrapper-style Wireshark MCP servers](README.md#compared-with-wrapper-style-wireshark-mcp-servers)。

## token 预算

`--max-tokens N` / DSL `budget(n)` 把"输出小"从宣传变成契约（token 估算 = `ceil(字符数 / 4)`）：文本超限时保留最长前缀并附固定标记

```text
[truncated: X of Y chars; raise --max-tokens or narrow with filter/select]
```

`--json` 结构化数据和 MCP `structuredContent.data` 永不截断。完整语义见 `sharkpipe inspect limits`。

## 安装渠道

| 渠道 | 命令 / 产物 |
|---|---|
| npm | `npx @sharkpipe/cli …` 或 `npm i -g @sharkpipe/cli` |
| 预编译发布包 | [latest release](https://github.com/therain2020/sharkpipe/releases/latest) 的 windows-x86_64 / linux-x86_64 / linux-musl（实验性）/ macos-x86_64 / macos-arm64 + `SHA256SUMS.txt` |
| GitHub Action | `uses: therain2020/sharkpipe@v0.6.1`（Linux runner，下载并校验发布包后跑门禁，可选输出 SARIF） |
| 源码 | `cargo install --git https://github.com/therain2020/sharkpipe sharkpipe-cli` |

平台：Windows 10/11 x86_64（实测，含 Npcap 实时抓包）、Linux x86_64（CI 测试）、macOS x86_64/arm64（CI 测试，实时抓包未实测）、浏览器 wasm（无文件系统、无实时抓包）。

## 测试与质量标准

631 个测试（2 个 ignored）、CI 覆盖 Windows/Linux/macOS + wasm 构建冒烟；tshark 差分测试（`tools/tshark_diff.ps1`，与 tshark 5.0.1 对拍 10+ 场景、1800+ 项检查，0 项未解释）；解剖不变量门禁（协议层必须恰好平铺 `[0, frame_len)`）；固定种子的 fuzz 测试（0 panic）。MIT 协议。

## 链接

- Playground：<https://therain2020.github.io/sharkpipe/>
- 英文 README（完整文档）：[README.md](README.md)
- CI 门禁指南：[docs/ci.md](docs/ci.md) · npm 发布：[docs/npm.md](docs/npm.md)
- 变更日志：[CHANGELOG.md](CHANGELOG.md)
