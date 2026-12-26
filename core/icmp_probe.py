"""ICMP Echo 探测公共模块

回环测试、网关测试、普通目标 ping 都走这里，避免三处重复写收发逻辑。

小知识：
- IPv4 的 Echo 请求 / 应答用 ICMP type 8 / type 0 表示；
- IPv6 的 Echo 请求 / 应答是 ICMPv6 的 type 128 / type 129，并且校验和由网卡/协议栈处理，
  Scapy 会自动计算；
- 判断“这次回复是不是我发的那个探测包”，要看 ICMP 的 id 和 seq 是否对得上，
  不能只看“收到了一个包”。
"""
import ipaddress
import os
import socket
import time

from scapy.all import ICMP, IP, IPv6, Raw, sr1
from scapy.layers.inet6 import ICMPv6EchoReply, ICMPv6EchoRequest


def resolve_target(target: str, family: int = 0) -> tuple:
    """把目标解析成 IP 地址，返回 (IP字符串, 'IPv4' 或 'IPv6')。

    family: 0=自动，4=只接受 IPv4，6=只接受 IPv6。
    目标既可以写 IP（如 192.168.1.1、::1），也可以写域名（如 example.com）。
    """
    host = str(target).strip()
    if not host:
        raise ValueError("目标不能为空")

    # 先试试是不是直接的 IP 地址
    try:
        ip = ipaddress.ip_address(host)
        version = "IPv6" if ip.version == 6 else "IPv4"
        if family == 4 and ip.version != 4:
            raise ValueError(f"{host} 是 IPv6 地址，但指定了只测试 IPv4")
        if family == 6 and ip.version != 6:
            raise ValueError(f"{host} 是 IPv4 地址，但指定了只测试 IPv6")
        return str(ip), version
    except ValueError as e:
        # 如果是“版本不匹配”这种我们自己抛出的错误，就原样抛出；否则当作域名继续解析
        if "指定了只测试" in str(e):
            raise

    af = {0: socket.AF_UNSPEC, 4: socket.AF_INET, 6: socket.AF_INET6}[family]
    infos = socket.getaddrinfo(host, None, af, socket.SOCK_DGRAM)
    if not infos:
        raise ValueError(f"无法解析目标主机：{host}")
    # getaddrinfo 可能返回多个地址，这里取解析结果里的第一个
    addr = infos[0][4][0]
    ip = ipaddress.ip_address(addr)
    version = "IPv6" if ip.version == 6 else "IPv4"
    return str(ip), version


def icmp_echo(target: str, count: int = 4, timeout: float = 1.5,
              family: int = 0, ident: int = None, payload: bytes = None) -> dict:
    """向目标发送 count 个 ICMP Echo 请求，统计回包情况。

    返回一个结果字典，字段：
      success, target, resolved_ip, version, sent, received, lost, loss_percent,
      rtt_ms, rtt_min, rtt_avg, rtt_max, ttl, returncode, ERROR
    """
    now_text = time.strftime("%Y-%m-%d, %H:%M:%S")
    result = {
        "success": False,
        "testtime": now_text,
        "target": str(target),
        "resolved_ip": None,
        "version": None,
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
        "ERROR": None,
    }
    count = max(1, int(count))
    timeout = float(timeout)
    if timeout <= 0:
        timeout = 1.0
    if ident is None:
        ident = os.getpid() & 0xFFFF       # 用进程号当 ICMP id，区分不同进程的探测包
    if payload is None:
        payload = b"net_lab-icmp-probe"   # 探测数据，回复里应该原样带回来

    try:
        dest, version = resolve_target(target, family)
        result["resolved_ip"] = dest
        result["version"] = version

        for seq in range(1, count + 1):
            if version == "IPv4":
                packet = IP(dst=dest) / ICMP(id=ident, seq=seq) / Raw(payload)
            else:
                packet = IPv6(dst=dest) / ICMPv6EchoRequest(id=ident, seq=seq, data=payload)

            start = time.perf_counter()
            reply = sr1(packet, timeout=timeout, verbose=0)
            elapsed_ms = (time.perf_counter() - start) * 1000
            result["sent"] += 1

            if reply is None:
                continue   # 等超时了也没回包

            if version == "IPv4":
                matched = (
                    reply.haslayer(ICMP)
                    and reply[ICMP].type == 0          # 0 = Echo Reply
                    and reply[ICMP].id == ident
                    and reply[ICMP].seq == seq
                )
            else:
                matched = (
                    reply.haslayer(ICMPv6EchoReply)
                    and reply[ICMPv6EchoReply].id == ident
                    and reply[ICMPv6EchoReply].seq == seq
                )

            if matched:
                result["received"] += 1
                result["rtt_ms"].append(round(elapsed_ms, 3))
                if result["ttl"] is None:
                    if version == "IPv4" and reply.haslayer(IP):
                        result["ttl"] = reply[IP].ttl
                    elif version == "IPv6" and reply.haslayer(IPv6):
                        result["ttl"] = reply[IPv6].hlim   # IPv6 叫 Hop Limit，作用类似 TTL
    except Exception as e:
        # 域名解析失败、没有权限、网卡异常等，都记到 ERROR 里，不直接崩掉程序
        result["ERROR"] = f"{type(e).__name__}: {e}"

    result["lost"] = result["sent"] - result["received"]
    if result["sent"] > 0:
        result["loss_percent"] = round(result["lost"] / result["sent"] * 100, 1)
    rtts = result["rtt_ms"]
    if rtts:
        result["rtt_min"] = min(rtts)
        result["rtt_max"] = max(rtts)
        result["rtt_avg"] = round(sum(rtts) / len(rtts), 3)
    result["success"] = result["received"] > 0
    result["returncode"] = 0 if result["success"] else 1
    return result
