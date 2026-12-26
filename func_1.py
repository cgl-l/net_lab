"""网络连通性测试：普通目标（IPv4 / IPv6 / 域名）

原来这里调用 Windows 自带 ping.exe，但这台电脑的 ping.exe 坏了（总是 transmit failed），
所以改成调用 core/icmp_probe.py 用 Scapy 直接收发 ICMP Echo。
"""
from pathlib import Path

from core.icmp_probe import icmp_echo


def ping_host(target: str, count: int = 4, timeout: float = 1.5,
              family: int = 0) -> dict:
    """向 target 发 count 个 ICMP Echo，返回结果字典。

    family: 0=自动识别（默认），4=强制 IPv4，6=强制 IPv6。
    """
    result = icmp_echo(target, count=count, timeout=timeout, family=family,
                       payload=b"net_lab-ping-probe")
    result["command"] = (
        f"scapy sr1 ICMP Echo {result.get('resolved_ip') or target} "
        f"count={count} timeout={timeout}s"
    )
    return result


def save_report(result: dict, path: Path) -> Path:
    """把 ping 结果写成文本报告，返回实际路径。"""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    rtt_text = ", ".join(f"{x} ms" for x in result.get("rtt_ms", [])) or "无"
    content = (
        f"测试类型: ICMP 连通性测试（{result.get('version') or '未知协议'}）\n"
        f"测试时间: {result.get('testtime')}\n"
        f"输入目标: {result.get('target')}\n"
        f"解析后地址: {result.get('resolved_ip') or '未解析'}\n"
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
