"""net_lab —— 分层网络诊断小工具（命令行入口）

用法示例（在 D:\\net_lab 目录下执行，推荐加 -X utf8 防止 Windows 控制台中文乱码）：
    .venv\\Scripts\\python.exe -X utf8 main.py                 # 看配置并写一条启动日志（原行为）
    .venv\\Scripts\\python.exe -X utf8 main.py ping            # ping config.yaml 里的 target
    .venv\\Scripts\\python.exe -X utf8 main.py ping example.com -c 4 --family 4
    .venv\\Scripts\\python.exe -X utf8 main.py loopback        # 本机 IPv4 回环测试
    .venv\\Scripts\\python.exe -X utf8 main.py loopback --version IPv6
    .venv\\Scripts\\python.exe -X utf8 main.py gateway         # 测试默认网关是否回 ICMP
    .venv\\Scripts\\python.exe -X utf8 main.py sniff --duration 10 --filter icmp
    .venv\\Scripts\\python.exe -X utf8 main.py pcap data\\capture_xxx.pcap          # 每包一行摘要
    .venv\\Scripts\\python.exe -X utf8 main.py pcap data\\capture_xxx.pcap -v       # 展开每一层
    .venv\\Scripts\\python.exe -X utf8 main.py pcap data\\capture_xxx.pcap -n 10    # 只看前 10 个包

说明：这台电脑的 Windows 自带 ping.exe 已损坏，所以所有连通性测试都用 Scapy 直接收发 ICMP。
"""
from __future__ import annotations

import argparse
import sys
from datetime import datetime
from pathlib import Path

import yaml

base_dir = Path(__file__).parent    # __file__ 表示当前的 main.py 文件，.parent 表示它所在目录（D:\net_lab）
config_path = base_dir / "config.yaml"
log_path = base_dir / "logs" / "run.log"
output_dir = base_dir / "output"
data_dir = base_dir / "data"


def load_config() -> dict:
    """读取 config.yaml；文件不存在或格式不对时返回空字典，不让程序直接崩掉。"""
    try:
        with open(config_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)   # yaml.safe_load 把 YAML 内容转换成 Python 字典
        return data if isinstance(data, dict) else {}
    except Exception as e:
        print(f"[警告] 读取配置 {config_path} 失败：{type(e).__name__}: {e}")
        return {}


def append_log(message: str) -> None:
    """往 logs/run.log 追加一行日志；目录或文件不存在时自动创建。"""
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)   # 之前 logs 不存在时会 PermissionError
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(f"[{now}] {message}\n")
    except Exception as e:
        # 日志写不进去不应该让诊断结果丢失，只提醒一下
        print(f"[警告] 写日志失败：{type(e).__name__}: {e}")


def _timestamp() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def _print_probe_result(result: dict, ok_text: str, fail_text: str) -> None:
    """把 ping / loopback / gateway 三者共有的统计信息打印出来，减少重复代码。"""
    print(f"  发送/收到/丢失: {result.get('sent', 0)} / {result.get('received', 0)} / {result.get('lost', 0)}  丢包率={result.get('loss_percent', 100.0)}%")
    rtts = ", ".join(f"{x} ms" for x in result.get("rtt_ms", [])) or "无"
    print(f"  RTT: {rtts}  (最小/平均/最大 = {result.get('rtt_min')} / {result.get('rtt_avg')} / {result.get('rtt_max')} ms)")
    print(f"  TTL/Hop Limit: {result['ttl'] if result.get('ttl') is not None else '无'}")
    if result.get("ERROR"):
        print(f"  异常: {result['ERROR']}")
    if result.get("success"):
        print(f"  结论: {ok_text}")
    elif result.get("sent", 0) > 0 and not result.get("ERROR"):
        print(f"  结论: {fail_text}")
    else:
        print("  结论: 失败")


def _save_report_with_prefix(result: dict, args, save_report, default_prefix: str) -> Path | None:
    """保存报告；保存失败不影响测试结论，只打印警告。"""
    out_path = Path(args.output) if args.output else output_dir / f"{default_prefix}_{_timestamp()}.txt"
    try:
        saved = save_report(result, out_path)
        print(f"  报告已保存: {saved}")
        return saved
    except Exception as e:
        print(f"  [警告] 保存报告失败：{type(e).__name__}: {e}")
        return None


# ---------------------------------------------------------------------------
# 子命令：ping（任意目标 ICMP 连通性）
# ---------------------------------------------------------------------------
def cmd_ping(args, config: dict) -> int:
    from func_1 import ping_host, save_report

    target = args.target or config.get("target") or "127.0.0.1"
    if args.timeout is not None:
        timeout = float(args.timeout)
    else:
        timeout = float(config.get("timeout", 1.5))
    if timeout <= 0:
        print("[参数错误] timeout 必须大于 0 秒", file=sys.stderr)
        return 2
    family = {"auto": 0, "4": 4, "6": 6}[str(args.family)]
    count = max(1, int(args.count))

    print(f"ICMP 测试目标: {target}  (次数={count}, 每次超时={timeout}s, 地址族={args.family})")
    result = ping_host(target, count=count, timeout=timeout, family=family)

    print(f"  测试时间: {result['testtime']}")
    print(f"  解析地址: {result.get('resolved_ip') or '未解析'}  ({result.get('version') or '未知协议'})")
    _print_probe_result(
        result,
        "成功，收到了 ICMP Echo Reply",
        "等待超时没有收到回包（对方可能离线、屏蔽了 ICMP，或中间网络不通）",
    )
    _save_report_with_prefix(result, args, save_report, "ping")
    append_log(
        f"ping target={target} resolved={result.get('resolved_ip')} family={args.family} "
        f"count={count} sent={result['sent']} received={result['received']} "
        f"success={result['success']} error={result.get('ERROR')}"
    )
    return 0 if result["success"] else 1


# ---------------------------------------------------------------------------
# 子命令：loopback（本机回环）
# ---------------------------------------------------------------------------
def cmd_loopback(args, config: dict) -> int:
    from core.LOHST_loopback_test import Ping_LHOST_loopback, save_report

    count = max(1, int(args.count))
    timeout = args.timeout if args.timeout is not None else 1.5
    if timeout <= 0:
        print("[参数错误] timeout 必须大于 0 秒", file=sys.stderr)
        return 2
    print(f"本机回环测试: {args.version}  (次数={count}, 每次超时={timeout}s)")
    result = Ping_LHOST_loopback(IPverison=args.version, count=count, timeout=timeout)

    print(f"  测试时间: {result['testtime']}")
    print(f"  目标主机: {result.get('host') or '未知'}  ({result.get('version')})")
    _print_probe_result(result, "成功，本机回环协议栈正常", "等待超时没有收到回环回复")
    _save_report_with_prefix(result, args, save_report, f"loopback_{result.get('version', 'IPv4')}")
    append_log(
        f"loopback version={result.get('version')} host={result.get('host')} sent={result['sent']} "
        f"received={result['received']} success={result['success']} error={result.get('ERROR')}"
    )
    return 0 if result["success"] else 1


# ---------------------------------------------------------------------------
# 子命令：gateway（网关 ICMP）
# ---------------------------------------------------------------------------
def cmd_gateway(args, config: dict) -> int:
    from func_2 import gateway_icmp_test, save_report

    count = max(1, int(args.count))
    timeout = args.timeout if args.timeout is not None else 1.0
    if timeout <= 0:
        print("[参数错误] timeout 必须大于 0 秒", file=sys.stderr)
        return 2
    print(f"网关 ICMP 测试  (次数={count}, 每次超时={timeout}s)")
    result = gateway_icmp_test(target=args.target, count=count, timeout=timeout)

    print(f"  测试时间: {result['testtime']}")
    print(f"  默认网关: {result.get('gateway') or '未找到'}   实际探测目标: {result.get('target') or '未知'}")
    print(f"  本机源 IP: {result.get('source_ip') or '未知'}   网卡: {result.get('iface') or '未知'}")
    _print_probe_result(result, "成功，网关回复了 ICMP Echo Reply",
                        "没有收到网关回包（网关可能屏蔽了 ICMP，不一定是断网）")
    _save_report_with_prefix(result, args, save_report, "gateway")
    append_log(
        f"gateway={result.get('gateway')} target={result.get('target')} sent={result['sent']} "
        f"received={result['received']} success={result['success']} error={result.get('ERROR')}"
    )
    return 0 if result["success"] else 1


# ---------------------------------------------------------------------------
# 子命令：sniff（实时抓包 + 保存 pcap）
# ---------------------------------------------------------------------------
def cmd_sniff(args, config: dict) -> int:
    from core.pcap_reader import summarize_packet
    from core.sniffer import capture_packets, default_pcap_path, save_pcap

    duration = float(args.duration)
    count = int(args.count)
    if duration <= 0:
        print("[参数错误] duration 必须大于 0 秒", file=sys.stderr)
        return 2
    if count < 0:
        print("[参数错误] count 不能是负数（0 表示不限）", file=sys.stderr)
        return 2
    bpf = args.filter or None
    print(f"开始抓包: 时长最多 {duration}s, 包数量上限={count if count > 0 else '不限'}, 过滤器={bpf or '无'}")
    print("提示：只抓取经过本机网卡的流量，请只在自己的设备/靶场使用；Ctrl+C 可以提前结束并保存已抓到的包。")

    live_shown = {"n": 0}
    max_live = max(0, int(args.show))

    def on_packet(pkt):
        # 只打印摘要，不打印完整数据；--show 0 表示抓包时不实时显示
        if live_shown["n"] < max_live:
            live_shown["n"] += 1
            try:
                print(f"  [{live_shown['n']:>4}] {summarize_packet(pkt)}")
            except Exception as e:
                print(f"  [{live_shown['n']:>4}] <无法显示摘要: {type(e).__name__}: {e}>")

    result = capture_packets(iface=args.iface, bpf_filter=bpf, duration=duration, count=count,
                             on_packet=on_packet if max_live > 0 else None)

    print(f"抓包结束: 网卡={result['iface'] or '未知'}  实际耗时={result['elapsed']}s  抓到 {result['count']} 个包")
    if result.get("error"):
        print(f"抓包异常/提示: {result['error']}")

    saved = None
    if result["count"] > 0:
        out_path = Path(args.output) if args.output else default_pcap_path(base_dir, prefix="capture")
        if out_path.suffix.lower() not in (".pcap", ".cap"):
            print("[警告] 目前只保存经典 .pcap 格式，建议用 .pcap 作为输出文件名")
        try:
            saved = save_pcap(result["packets"], out_path)
            print(f"pcap 已保存: {saved}  ({saved.stat().st_size} 字节)")
            print(f"可以用这个命令离线分析: .venv\\Scripts\\python.exe -X utf8 main.py pcap \"{saved}\" -v")
        except Exception as e:
            print(f"  [警告] 保存 pcap 失败：{type(e).__name__}: {e}")
    else:
        print("没有抓到数据包，不生成 pcap 文件（可以检查过滤器是否太窄，或这段时间网卡确实没流量）。")

    append_log(
        f"sniff iface={result['iface']} filter={bpf or ''} duration={duration} count={result['count']} "
        f"saved={saved or ''} error={result.get('error') or ''}"
    )
    if result.get("error") and result["count"] == 0:
        return 1
    return 0 if result.get("error") is None else 1


# ---------------------------------------------------------------------------
# 子命令：pcap（离线解析 pcap）
# ---------------------------------------------------------------------------
def cmd_pcap(args, config: dict) -> int:
    from core.pcap_reader import analyze_pcap

    if args.limit is not None and args.limit <= 0:
        print("[参数错误] --limit 必须是大于 0 的整数", file=sys.stderr)
        return 2
    path = Path(args.file)
    if not path.is_absolute() and not path.exists():
        # 允许用户在别的目录运行时，也自动在项目目录下找文件
        candidate = base_dir / path
        if candidate.exists():
            path = candidate

    result = analyze_pcap(path, verbose=args.verbose, limit=args.limit)
    if result.get("error"):
        print(f"解析失败: {result['error']}")
        append_log(f"pcap file={path} error={result['error']}")
        return 1

    total = result["total"]
    shown = result["shown"]
    print(f"pcap 文件: {path}")
    print(f"数据包总数: {total}   本次显示: {shown}  ({'展开每一层' if args.verbose else '每包一行摘要，加 -v 可展开'}；首包时间戳={result.get('first_timestamp')})")
    if total == 0:
        print("这个文件里没有任何数据包。")
        append_log(f"pcap file={path} total=0")
        return 0

    stats = "  ".join(f"{k}={v}" for k, v in result.get("protocol_counts", {}).items())
    print(f"协议统计: {stats}")
    print("-" * 72)
    text = "\n".join(result["lines"])
    print(text)

    out_path = Path(args.output) if args.output else output_dir / f"pcap_{path.stem}_{'verbose' if args.verbose else 'summary'}.txt"
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text + "\n", encoding="utf-8")
        print("-" * 72)
        print(f"解析结果已保存: {out_path}")
    except Exception as e:
        print(f"  [警告] 保存解析结果失败：{type(e).__name__}: {e}")

    append_log(f"pcap file={path} total={total} shown={shown} verbose={args.verbose} report={out_path}")
    return 0


# ---------------------------------------------------------------------------
# 参数解析
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="main.py",
        description="net_lab: 分层网络诊断小工具（ICMP 连通性 / 网关 / 抓包 / pcap 离线解析）。所有连通性测试用 Scapy 完成。",
    )
    sub = parser.add_subparsers(dest="command", metavar="子命令")

    p = sub.add_parser("ping", help="对任意 IP / 域名做 ICMP 连通性测试（默认用 config.yaml 的 target）")
    p.add_argument("target", nargs="?", default=None, help="目标 IP 或域名，省略则用 config.yaml 的 target")
    p.add_argument("-c", "--count", type=int, default=4, help="发送几个探测包（默认 4）")
    p.add_argument("-t", "--timeout", type=float, default=None, help="每个包等待回复的秒数（默认用 config.yaml 的 timeout）")
    p.add_argument("--family", choices=["auto", "4", "6"], default="auto", help="地址族：auto/IPv4/IPv6（默认 auto）")
    p.add_argument("-o", "--output", default=None, help="报告保存路径（默认 output/ping_时间.txt）")
    p.set_defaults(func=cmd_ping)

    p = sub.add_parser("loopback", help="本机回环测试（127.0.0.1 / ::1）")
    p.add_argument("--version", choices=["IPv4", "IPv6"], default="IPv4", help="回环版本（默认 IPv4）")
    p.add_argument("-c", "--count", type=int, default=2, help="发送几个探测包（默认 2）")
    p.add_argument("-t", "--timeout", type=float, default=None, help="每个包等待回复的秒数（默认 1.5）")
    p.add_argument("-o", "--output", default=None, help="报告保存路径（默认 output/loopback_版本_时间.txt）")
    p.set_defaults(func=cmd_loopback)

    p = sub.add_parser("gateway", help="默认网关 ICMP 回包测试")
    p.add_argument("--target", default=None, help="改成探测指定 IP（默认自动取本机默认网关）")
    p.add_argument("-c", "--count", type=int, default=3, help="发送几个探测包（默认 3）")
    p.add_argument("-t", "--timeout", type=float, default=None, help="每个包等待回复的秒数（默认 1.0）")
    p.add_argument("-o", "--output", default=None, help="报告保存路径（默认 output/gateway_时间.txt）")
    p.set_defaults(func=cmd_gateway)

    p = sub.add_parser("sniff", help="在网卡上实时抓包，可选保存为 pcap")
    p.add_argument("-d", "--duration", type=float, default=10.0, help="抓包持续秒数（默认 10）")
    p.add_argument("-c", "--count", type=int, default=0, help="抓够多少个包就提前结束，0=不限（默认 0）")
    p.add_argument("-f", "--filter", default=None, help='BPF 过滤器，例如 "icmp"、"tcp port 80"、"udp port 53"')
    p.add_argument("--iface", default=None, help="指定网卡（默认当前上网的网卡）")
    p.add_argument("--show", type=int, default=10, help="抓包过程中实时显示多少个包的摘要，0=不显示（默认 10）")
    p.add_argument("-o", "--output", default=None, help="pcap 保存路径（默认 data/capture_时间.pcap）")
    p.set_defaults(func=cmd_sniff)

    p = sub.add_parser("pcap", help="离线解析 pcap 文件，每包一行摘要，-v 展开每一层")
    p.add_argument("file", help="pcap 文件路径")
    p.add_argument("-v", "--verbose", action="store_true", help="展开每个包的每一层字段")
    p.add_argument("-n", "--limit", type=int, default=None, help="最多显示前 N 个包（默认全部）")
    p.add_argument("-o", "--output", default=None, help="解析文本保存路径（默认 output/pcap_文件名_模式.txt）")
    p.set_defaults(func=cmd_pcap)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    config = load_config()

    if args.command is None:
        # 不指定子命令时保留原来 main.py 的行为：打印配置 + 写启动日志，并给出提示
        target = config.get("target", "未知")
        timeout = config.get("timeout", "未知")
        append_log(f"启动 目标={target}, 超时={timeout}")
        print("目标地址：", target)
        print("超时时间：", timeout)
        print("项目启动成功，日志已写入 logs/run.log")
        print("可用子命令: ping / loopback / gateway / sniff / pcap   （加 -h 查看详细用法）")
        return 0

    try:
        return int(args.func(args, config) or 0)
    except KeyboardInterrupt:
        print("\n已取消。", file=sys.stderr)
        return 130
    except Exception as e:
        # 兜底：任何没预料到的错误都尽量给中文提示 + 写进日志，而不是一整屏 traceback
        print(f"[错误] {type(e).__name__}: {e}", file=sys.stderr)
        append_log(f"{args.command} 未处理异常 {type(e).__name__}: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
