# net_lab —— 分层网络诊断小工具

一个适合网络/网络安全入门练习的 Python 命令行小工具：从本机回环、网关 ICMP 测试开始，
到实时抓包、保存 pcap，再到离线把一个 pcap 文件按协议一层层“翻译”成人能看懂的文字。

> 仅用于**自己的设备和你明确获授权的靶场/实验网络**。请勿用来探测、抓取或干扰他人的网络和流量。

## 功能一览

| 子命令 | 作用 |
| --- | --- |
| `ping` | 对任意 IP / 域名发 ICMP Echo（支持 IPv4、IPv6、自动识别），统计 RTT、丢包率、TTL |
| `loopback` | 本机回环测试：`127.0.0.1`（IPv4）/ `::1`（IPv6） |
| `gateway` | 自动找到当前默认网关并测试它是否回 ICMP Echo Reply |
| `sniff` | 在指定网卡上实时抓包，边抓边打印摘要，可把抓到的包保存成 `.pcap` |
| `pcap` | 离线解析 `.pcap`：默认每包一行摘要，加 `-v` 展开 Ethernet/ARP/IP/IPv6/TCP/UDP/ICMP/ICMPv6/DNS/HTTP 等每一层字段 |

所有连通性探测都**通过 Scapy 直接收发 ICMP**，不依赖 Windows 自带 `ping.exe`
（这台电脑上的 `ping.exe` 已损坏，总是返回 transmit failed 之类的错误，不能作为诊断依据）。

## 目录结构

```text
net_lab/
├─ main.py                    # 统一命令行入口（argparse 子命令）
├─ func_1.py                  # 任意目标的 ICMP 连通性测试（ping_host / save_report）
├─ func_2.py                  # 默认网关 ICMP 回包测试（gateway_icmp_test / save_report）
├─ config.yaml                # 默认配置：target（ping 默认目标）、timeout（每个包等待秒数）
├─ requirements.txt           # Python 依赖：scapy、PyYAML
├─ core/
│  ├─ icmp_probe.py           # 公共 ICMP Echo 探测模块（回环/网关/通用 ping 都调用它）
│  ├─ LOHST_loopback_test.py  # 本机回环测试（保留原文件名和 Ping_LHOST_loopback 接口）
│  ├─ sniffer.py              # 实时抓包 + 保存 pcap
│  └─ pcap_reader.py          # 离线 pcap 解析 + 摘要/分层详情
├─ docs/
│  └─ GITHUB_GUIDE.md         # 给初学者看的 Git / GitHub 上手指南（不影响程序运行）
├─ data/                      # 抓包保存的 .pcap（默认不进 Git）
├─ logs/                      # 运行日志 run.log（默认不进 Git）
└─ output/                    # 测试报告/解析结果（默认不进 Git）
```

> 说明：`LOHST_loopback_test.py`、`Ping_LHOST_loopback` 以及参数名 `IPverison`
> 都是沿用的原有命名（原拼写未改），避免破坏已有调用。

## 安装

环境：Windows + Python 3.11（本项目用 3.11.6 实测），实时抓包需要安装 **Npcap**
（安装时勾选“WinPcap API 兼容模式”即可，Scapy 依赖它访问网卡）。

在 `D:\net_lab` 目录下：

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

或手动安装：

```powershell
.\.venv\Scripts\python.exe -m pip install scapy PyYAML
```

> 以后例子都直接写 `.venv\Scripts\python.exe`。如果你已经把虚拟环境激活，也可以直接写 `python`。
> 推荐加上 `-X utf8`，避免 Windows 默认 GBK 控制台显示中文报错或乱码。

## 用法示例

以下命令都在 `D:\net_lab` 目录下执行。

### 1. 直接启动（保留原行为）

```powershell
.\.venv\Scripts\python.exe -X utf8 main.py
```

会读取 `config.yaml`，打印目标/超时并往 `logs/run.log` 写一条启动日志（`logs` 目录不存在会自动创建）。

### 2. ICMP 连通性测试：`ping`

```powershell
# 用 config.yaml 里的默认 target（默认 127.0.0.1）
.\.venv\Scripts\python.exe -X utf8 main.py ping

# 指定目标、次数、每包超时
.\.venv\Scripts\python.exe -X utf8 main.py ping example.com -c 4 -t 2

# 强制只测 IPv4 / 只测 IPv6 / 自动识别
.\.venv\Scripts\python.exe -X utf8 main.py ping example.com --family 4
.\.venv\Scripts\python.exe -X utf8 main.py ping example.com --family 6
.\.venv\Scripts\python.exe -X utf8 main.py ping ::1 --family 6

# 报告保存到指定路径
.\.venv\Scripts\python.exe -X utf8 main.py ping 192.168.1.1 -c 3 -o output\my_ping.txt
```

输出包含：解析出的地址和协议版本、发送/收到/丢失、丢包率、每次 RTT、最小/平均/最大 RTT、
回包的 TTL（IPv6 为 Hop Limit）、结论；同时自动保存一份文本报告到 `output\`。
**注意**：没收到回包不一定是断网，对方或中间防火墙完全可能屏蔽 ICMP；而且国内网络对公网目标的
ICMP 丢包很常见，看到部分丢包先结合 `gateway`、`sniff` 等再判断。

### 3. 本机回环：`loopback`

```powershell
# 默认 IPv4（127.0.0.1），发 2 次
.\.venv\Scripts\python.exe -X utf8 main.py loopback

# IPv6（::1）
.\.venv\Scripts\python.exe -X utf8 main.py loopback --version IPv6

# 自定义次数/超时/报告路径
.\.venv\Scripts\python.exe -X utf8 main.py loopback --version IPv4 -c 4 -t 1.5 -o output\loop.txt
```

回环走的是本机协议栈，不经过网卡：如果能收到回复，说明 IPv4/IPv6 协议栈和回环接口正常。
（本机实测：IPv4、IPv6 均 2/2 收到回复。）

### 4. 网关 ICMP 回包测试：`gateway`

```powershell
# 自动找当前默认网关（通过 scapy 路由表），发 3 个探测
.\.venv\Scripts\python.exe -X utf8 main.py gateway

# 改探测次数/超时，或者改成探测指定 IP
.\.venv\Scripts\python.exe -X utf8 main.py gateway -c 5 -t 1.5
.\.venv\Scripts\python.exe -X utf8 main.py gateway --target 192.168.1.1
```

输出包含：默认网关 IP、本机源 IP、实际使用的网卡、RTT、回包 TTL、结论。
网关也可能屏蔽 ICMP，此时“没回包”不等于网关一定不通（可以再结合 ARP 等观察）。

### 5. 实时抓包：`sniff`

```powershell
# 用默认网卡抓 10 秒（默认显示前 10 个包的实时摘要）
.\.venv\Scripts\python.exe -X utf8 main.py sniff

# 抓 8 秒、过滤 icmp、实时最多显示 20 个包，并保存到 data\icmp_demo.pcap
.\.venv\Scripts\python.exe -X utf8 main.py sniff -d 8 -f "icmp" --show 20 -o data\icmp_demo.pcap

# 抓满 4 个包就提前结束（最长等 8 秒）
.\.venv\Scripts\python.exe -X utf8 main.py sniff -d 8 -c 4 -f "icmp" -o data\icmp_demo.pcap

# 指定网卡，抓 DNS 流量
.\.venv\Scripts\python.exe -X utf8 main.py sniff --iface "Realtek Gaming 2.5GbE Family Controller" -d 10 -f "udp port 53"

# 抓包过程中不实时显示摘要（只保存）
.\.venv\Scripts\python.exe -X utf8 main.py sniff -d 5 --show 0 -o data\demo.pcap
```

参数：

- `-d/--duration`：最多抓多少秒（默认 10，必须大于 0）
- `-c/--count`：抓满多少个包提前结束；`0` 表示不限制（默认 0）；总时长仍受 `-d` 限制
- `-f/--filter`：BPF 过滤表达式，和 tcpdump/Wireshark 相同，例如 `"icmp"`、`"tcp port 80"`、`"udp port 53"`、`"host 192.168.1.1"`
- `--iface`：指定网卡（默认自动用当前上网的网卡）；不是监听 `0.0.0.0`，只监听你指定/默认的那一块网卡
- `--show`：抓包时实时最多打印多少个包的摘要，`0` 表示不打印（默认 10）
- `-o/--output`：pcap 保存路径（默认 `data\capture_日期_时间.pcap`）；如果没写后缀会自动补 `.pcap`，建议用 `.pcap`（目前只保存经典 pcap 格式）

行为说明：

- 抓包期间按 **Ctrl+C** 会提前结束，并把**已经抓到**的包保存下来（不会丢）。
- 如果过滤器写错（BPF 语法错误），会提示“抓包过滤器写错了……”，不会直接抛一大段 traceback。
- 如果一个包都没抓到，不会生成空的 pcap 文件。
- 需要管理员权限才能抓其他网卡/其他设备的流量？本工具只抓**经过本机指定网卡、当前用户权限可见**的包；普通用户权限即可抓到自己网卡上的进出流量（本项目实测非管理员可用）。
- 保存后给出下一步解析命令：`main.py pcap <文件> -v`。

一个动手小实验（开两个 PowerShell 窗口，都在 `D:\net_lab`）：

```powershell
# 窗口 A
.\.venv\Scripts\python.exe -X utf8 main.py sniff -d 6 -f "icmp" -o data\icmp_demo.pcap

# 窗口 B（在 A 开始打印“开始抓包”之后尽快执行）
.\.venv\Scripts\python.exe -X utf8 main.py gateway -c 2

# 等窗口 A 结束，再离线解析
.\.venv\Scripts\python.exe -X utf8 main.py pcap data\icmp_demo.pcap -v
```

### 6. 离线解析 pcap：`pcap`

```powershell
# 每包一行摘要（协议、源/目的、长度、关键信息），并保存文本结果到 output\pcap_文件名_summary.txt
.\.venv\Scripts\python.exe -X utf8 main.py pcap data\icmp_demo.pcap

# 展开每个包的每一层字段（类似 Wireshark 的协议树），保存到 output\pcap_文件名_verbose.txt
.\.venv\Scripts\python.exe -X utf8 main.py pcap data\icmp_demo.pcap -v

# 只看前 10 个包（协议统计仍按整个文件算）
.\.venv\Scripts\python.exe -X utf8 main.py pcap data\icmp_demo.pcap -n 10

# 指定解析结果保存路径
.\.venv\Scripts\python.exe -X utf8 main.py pcap data\icmp_demo.pcap -v -o output\my_parse.txt
```

支持解析的常见协议：

- 链路层：Ethernet、ARP（请求/应答）
- 网络层：IPv4、IPv6、ICMP（Echo 请求/应答及其他常见类型名）、ICMPv6（Echo、邻居发现 NS/NA、路由发现 RS/RA）
- 传输层：TCP（端口、Seq、Ack、标志、窗口、负载长度）、UDP（端口、长度）
- 应用层：DNS（查询/响应、问题、应答记录、TTL、rcode 等）、明文 HTTP/1.x（粗略提取起始行、头部、正文长度；**不解密 HTTPS**）

说明：

- pcap 中每个包的序号是文件里的顺序，时间列显示相对第一个包的时间差。
- 如果文件不存在或不是合法 pcap，会给出中文错误提示并返回非 0 退出码。
- 目前对 VLAN/分片/隧道等只做基础显示，不会重组 TCP 流；这是给后续扩展留的接口。

## GitHub 仓库与上手指南

本项目已托管在 GitHub：[`cgl-l/net_lab`](https://github.com/cgl-l/net_lab)（公开仓库，`main` 分支）。

- 如果你还不熟悉 Git / GitHub，推荐先看 **[GitHub 上手指南](docs/GITHUB_GUIDE.md)**：
  它用尽量短的话解释了工作区 / 暂存区 / 本地仓库 / GitHub 的关系，并给出每天的 `status → add → commit → push` 流程、常见报错和网页操作说明。
- 最简单的日常流程（在 `D:\net_lab` 下执行）：

```powershell
# 写完代码、跑完测试以后
git status                                # 看有哪些改动
git add .                                 # 放进暂存区
git commit -m "feat: 简单说明这次改了什么"  # 保存到本地历史
git push                                  # 上传到 GitHub
```

- 抓包文件 `data/*.pcap`、日志 `logs/*`、测试报告 `output/*`、虚拟环境 `.venv/` 和可能包含敏感信息的 `.env` 都已在 `.gitignore` 中忽略，**不会被提交**；请仍然不要把密码、token、私人流量包等放到项目里。
- 如果有人在 GitHub 网页上改过文件，推送前先 `git pull --no-rebase`；推送被拒绝时不要用 `--force`。
- 建议先在本地多做几次小提交，熟悉后再把改动 `push` 上去。

## 依赖版本

本项目实测环境：Python 3.11.6、scapy 2.8.0、PyYAML 6.0.4。

`requirements.txt` 写的是 `scapy>=2.8.0`、`PyYAML>=6.0`。如果你装的 scapy 版本不同导致
`AsyncSniffer` 行为差异，优先按上面的版本重装。踩过的一个坑已写在 `core/sniffer.py` 注释里：
Scapy 2.8.0 的 `AsyncSniffer(timeout=...)` 会直接抛 `ValueError`，所以抓包时限由 `capture_packets`
自己计时并调用 `stop()` 控制。

## 许可与声明

本项目为个人学习练习代码，未附带任何担保；请只在合法授权的环境中使用。
