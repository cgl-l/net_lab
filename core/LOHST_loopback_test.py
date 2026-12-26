"""网络连通性测试：本机回环（IPv4 / IPv6）

说明：这台电脑上的 Windows 自带 ping.exe 已损坏（总是返回 transmit failed），
所以这里改用 core/icmp_probe.py 的 Scapy 探测，再看有没有收到 Echo Reply。
这样既能判断“回环协议栈通不通”，也能拿到更真实的往返时间（RTT）。
"""
from pathlib import Path

from core.icmp_probe import icmp_echo


def Ping_LHOST_loopback(IPverison: str = "IPv4", count: int = 2, timeout: float = 2.0) -> dict:
    """向本机回环地址发送 count 个 ICMP Echo，返回一份结果字典。

    参数：
        IPverison: "IPv4"（目标 127.0.0.1）或 "IPv6"（目标 ::1）
                     注：参数名保留了原来的拼写，避免改动调用处。
        count:     发送几个探测包
        timeout:   每个包最多等几秒回复
    """
    version = (IPverison or "IPv4").strip()
    if version.lower() == "ipv6":
        version, host = "IPv6", "::1"
    elif version.lower() == "ipv4":
        version, host = "IPv4", "127.0.0.1"
    else:
        return {
            "success": False,
            "testtime": "",
            "host": "",
            "version": version,
            "command": "",
            "sent": 0,
            "received": 0,
            "lost": 0,
            "loss_percent": 100.0,
            "rtt_ms": [],
            "rtt_min": None,
            "rtt_avg": None,
            "rtt_max": None,
            "ttl": None,
            "returncode": 1,
            "ERROR": f"不支持的 IP 版本：{IPverison!r}，只支持 'IPv4' 或 'IPv6'",
        }

    # 复用公共探测模块，拿到统一格式的结果
    result = icmp_echo(host, count=count, timeout=timeout,
                       payload=b"net_lab-loopback-probe")
    result["host"] = host
    result["version"] = version
    result["command"] = f"scapy sr1 ICMP Echo {host} count={max(1, int(count))} timeout={float(timeout)}s"
    return result


def save_report(result: dict, path: Path) -> Path:
    """将结果字典写成报告文件，返回实际路径。

    注意：这里读取的键名必须和 Ping_LHOST_loopback 返回字典里的键名一致
    （之前写成了 result['time'] / result['host']，但字典里只有 'testtime'，所以会 KeyError）。
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)   # 上级目录不存在就创建，存在也不报错
    rtt_text = ", ".join(f"{x} ms" for x in result.get("rtt_ms", [])) or "无"
    content = (
        f"测试类型: 本机回环（{result.get('version', 'IPv4')}）\n"
        f"测试时间: {result.get('testtime')}\n"
        f"目标主机: {result.get('host')}\n"
        f"探测方式: {result.get('command')}\n"
        f"发送/收到/丢失: {result.get('sent')} / {result.get('received')} / {result.get('lost')}\n"
        f"丢包率: {result.get('loss_percent')}%\n"
        f"往返时间(RTT): {rtt_text}\n"
        f"最小/平均/最大 RTT: {result.get('rtt_min')} / {result.get('rtt_avg')} / {result.get('rtt_max')} ms\n"
        f"回包 TTL/Hop Limit: {result.get('ttl') if result.get('ttl') is not None else '无'}\n"
        f"返回码: {result.get('returncode')}\n"
        f"是否成功: {'是' if result.get('success') else '否'}\n"
        f"异常信息: {result.get('ERROR') or '无'}\n"
    )
    path.write_text(content, encoding="utf-8")
    return path
